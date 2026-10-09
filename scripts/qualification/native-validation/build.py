#!/usr/bin/env python3
"""Source-bound combined W07/W08 build, qualification and freeze tooling.

Commands and stage order are fixed in this module. Route files bind an explicitly
selected checkout and reviewed inputs; route data never supplies commands.
"""
import argparse
import datetime
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tomllib
import types

ARTIFACT_HELPER_SHA256 = 'b01c0eb41dd1c6c3d7a493efb6d9e006f8d9783930231dd62027b230c1a4596e'

HERE = Path(__file__).resolve().parent
R = HERE.parents[2]
sys.path.insert(0, str(R/'scripts'))
from cec_resource_policy import load_policy, require_fixed_budget, cpu_envelope, apply_cpu_envelope

RESOURCE_POLICY = None
P = R.parent
SUPPORT_ROOT = P/'cec-support'
S = SUPPORT_ROOT/'evidence'
EVIDENCE = None
ROUTE = None
ROUTE_SHA256 = None
SOURCE_VIEW_REFERENCE = None
FORMAL_VIEW_SCHEMA = 'cec-formal-qualification-source-view-binding-v1'
ROUTE_V2 = 'cec-w07-w08-successor-route-v2'
QUALIFICATION_V2 = 'cec-w07-w08-direct-qualification-v2'
COMMANDS_V2 = 'cec-w07-w08-source-view-stage-commands-v1'
SOURCE_REVIEW = None
EXTERNAL_MANIFEST = None
EXTERNAL_MANIFEST_SHA = None
SOURCE_REVIEW_SHA = None
GUARD_PATH = None
GUARD_SHA = None
TARGET = None
ARTIFACT = None
ARTIFACT_W07 = None
CANDIDATE = None
CANDIDATE_W07 = None
STAGE_EVIDENCE = None
CARGO = None
TOOLROOT = None
TOOLCHAIN_VERSION = None
CLANG = None
LIBCLANG = None
SCHEMA_PYTHON = None
SCHEMA_REQUIREMENTS = None
STATE = 'CANDIDATE_INDEPENDENT_REVIEW_REQUIRED_NATIVE_NOT_RUN'
PROFILE = ('Cargo.lock','artifacts/crypto-lock.json','artifacts/crypto-profile.json','artifacts/verification-key.bin')
LEAVES = {'generator':'cec-lab','node':'cec-node','wallet':'cec-wallet','engine':'engine',
          'helper':'helper','engine_guard':'engine_guard','driver':'cec-lab-driver.py',
          'concurrent_driver':'concurrent_load','concurrent_tests':'concurrent_load_tests',
          'sequential_driver':'end_to_end','sequential_tests':'end_to_end_tests',
          'scenario':'cec-scenarios.py', 'artifact_helper':'cec_artifacts.py'}
EMPTY_SHA256 = hashlib.sha256(b'').hexdigest()
REQUIRED_W08_PATHS = {'crates/cec-node/src/w08_gate.rs',
    'crates/cec-node/src/w08_gate/files.rs','crates/cec-node/src/w08_gate/tests.rs',
    'crates/cec-wallet/examples/concurrent_driver/release.rs',
    'crates/cec-wallet/examples/concurrent_driver/w08.rs',
    'crates/cec-lab/tests/w08_release_contract.py',
    'crates/cec-lab/tests/w08_namespace_contract.py'}
NAMESPACE_TESTS = ('crates/cec-lab/tests/w08_namespace_contract.py',
                   'crates/cec-lab/tests/namespace_plan_version.py')
REQUIRED_NAMESPACE_PATHS = {'scripts/ironwood-concurrent-namespace.py', *NAMESPACE_TESTS}
W07_PUBLIC = {
    'w07-bootstrap':'crates/cec-lab/tests/w07_pinned_bootstrap.py',
    'w07-preparation':'crates/cec-lab/tests/w07_preparation_contract.py',
    'w07-concurrent':'crates/cec-lab/tests/w07_concurrent_contract.py',
    'w07-coordinator':'crates/cec-lab/tests/w07_coordinator_contract.py',
    'w07-export':'crates/cec-lab/tests/w07_export_contract.py',
    'w07-outage':'crates/cec-lab/tests/benchmark_outage.py',
    'w07-accounting':'crates/cec-lab/tests/namespace_outage_accounting.py',
    'w07-cleanup':'crates/cec-lab/tests/namespace_outage_cleanup.py'}
REQUIRED_W07_PATHS = set(W07_PUBLIC.values()) | {
    'crates/cec-wallet/examples/concurrent_driver/barrier.rs',
    'crates/cec-wallet/examples/concurrent_driver/plan-v3.schema.json',
    'scripts/cec-benchmark-outage.py',
    'scripts/cec-w07-barrier-peer.py',
    'crates/cec-lab/tests/w07_barrier_peer.py',
    'crates/cec-lab/tests/w07_barrier_peer_runtime.py'}
REQUIRED_COMBINED_PATHS = REQUIRED_W08_PATHS | REQUIRED_W07_PATHS | REQUIRED_NAMESPACE_PATHS
PUBLIC_FIXTURE_MODULE = 'scripts/qualification/native-validation/fixtures.py'
PUBLIC_FIXTURE_PARENT = '.local/native-validation-public-fixtures'
PUBLIC_FIXTURE_NAME = 'w07-snapshot.json'
PUBLIC_FIXTURE_SCHEMA = 'cec-w07-explicit-snapshot-fixture-binding-v1'
PUBLIC_FIXTURE_INPUT_SCHEMA = 'cec-w07-explicit-snapshot-fixture-inputs-v1'
SNAPSHOT_LIFECYCLE_TEST = 'w07_after_warmup_checks_replace_stale_snapshot_and_allow_monotonic_replay'
SNAPSHOT_LIFECYCLE_SOURCE = 'crates/cec-wallet/examples/concurrent_driver/snapshot_tests.rs'
SNAPSHOT_LIFECYCLE_CENSUS_SCHEMA = 'cec-w07-example-ignored-test-census-v1'
EXAMPLE_IGNORED_ATTRIBUTE = re.compile(r'#\s*\[\s*ignore\b[^\]]*\]')
EXAMPLE_FUNCTION = re.compile(r'\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(')
NAMESPACE_SUITE_RUNNER = (
    'import importlib.util, pathlib, unittest\n'
    'root=pathlib.Path.cwd(); suite=unittest.TestSuite()\n'
    f'for index, relative in enumerate({NAMESPACE_TESTS!r}):\n'
    "    spec=importlib.util.spec_from_file_location('cec_namespace_suite_'+str(index),root/relative)\n"
    '    module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module)\n'
    '    suite.addTests(unittest.defaultTestLoader.loadTestsFromModule(module))\n'
    'result=unittest.TextTestRunner().run(suite)\n'
    'raise SystemExit(not result.wasSuccessful())\n')
ARCHIVE_COMMITTED = None
ARCHIVE_OPERATIONAL = None
STAGES = ('format','check','node-check','clippy','node-clippy','release',
          'node-no-run','node-public','examples-public','python-release','python-namespace',
          *W07_PUBLIC)
TIMEOUT = {'format':300,'check':1800,'node-check':1800,'clippy':1800,
           'node-clippy':1800,'release':1800,'node-no-run':1800,
           'node-public':600,'examples-public':900,'python-release':300,'python-namespace':300,
           **{stage:300 for stage in W07_PUBLIC}}
SELECTED = {'release':{'generator':('cec-lab','bin','cec-lab',False),
                       'production_node':('cec-node','bin','cec-node',False),
                       'wallet':('cec-wallet','bin','cec-wallet',False),
                       'concurrent_driver':('concurrent_load','example','cec-wallet',False),
                       'sequential_driver':('end_to_end','example','cec-wallet',False)},
            'node-no-run':{'node':('cec_node','lib','cec-node',True)},
            'examples-public':{'concurrent_tests':('concurrent_load','example','cec-wallet',True),
                               'sequential_tests':('end_to_end','example','cec-wallet',True)}}


def need(value, code):
    if not value: raise ValueError(code)


def absolute_path(value, code, *, must_exist=False):
    path = Path(value).expanduser()
    need(path.is_absolute() and '..' not in path.parts, code)
    try:
        resolved = path.resolve(strict=must_exist)
    except OSError as error:
        raise ValueError(code) from error
    need(resolved == path, code)
    return path


def configured_channel(root):
    try:
        config = tomllib.loads((root/'rust-toolchain.toml').read_text())
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise ValueError('RUST_TOOLCHAIN_CONFIG') from error
    version = config.get('toolchain', {}).get('channel')
    need(type(version) is str and re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version) is not None,
         'RUST_TOOLCHAIN_CHANNEL')
    return version


def configure(checkout, support, output, target_dir, artifact_w07, artifact_w08,
              candidate_w07, candidate_w08, *, route_path=None, route_sha256=None,
              source_review=None, source_review_sha256=None, external_manifest=None,
              external_manifest_sha256=None, guard_candidate=None,
              guard_candidate_sha256=None, cargo=None, source_view_binding=None,
              source_view_binding_sha256=None):
    """Set all mutable roots from caller-selected, canonical paths."""
    global P, R, SUPPORT_ROOT, S, EVIDENCE, ROUTE, ROUTE_SHA256
    global SOURCE_REVIEW, SOURCE_REVIEW_SHA, EXTERNAL_MANIFEST, EXTERNAL_MANIFEST_SHA
    global GUARD_PATH, GUARD_SHA, TARGET, ARTIFACT, ARTIFACT_W07, CANDIDATE
    global CANDIDATE_W07, STAGE_EVIDENCE, ARCHIVE_COMMITTED, ARCHIVE_OPERATIONAL
    global CARGO, TOOLROOT, TOOLCHAIN_VERSION, CLANG, LIBCLANG, SCHEMA_PYTHON
    global SCHEMA_REQUIREMENTS, SOURCE_VIEW_REFERENCE, RESOURCE_POLICY

    RESOURCE_POLICY = None

    need((source_view_binding is None)==(source_view_binding_sha256 is None),
         'FORMAL_SOURCE_VIEW_REFERENCE_PAIR')
    SOURCE_VIEW_REFERENCE = None
    if source_view_binding is not None:
        path=absolute_path(source_view_binding,'FORMAL_SOURCE_VIEW_REFERENCE_PATH',must_exist=True)
        need(digest(source_view_binding_sha256),'FORMAL_SOURCE_VIEW_REFERENCE_PIN')
        SOURCE_VIEW_REFERENCE={'path':str(path),'sha256':source_view_binding_sha256}

    R = absolute_path(checkout, 'CHECKOUT_PATH', must_exist=True)
    need(R.is_dir() and (R/'Cargo.toml').is_file() and (R/'scripts').is_dir()
         and HERE==R/'scripts/qualification/native-validation', 'CEC_CHECKOUT_REQUIRED')
    P = R.parent
    SUPPORT_ROOT = absolute_path(support, 'SUPPORT_PATH', must_exist=True)
    need(SUPPORT_ROOT.is_dir() and SUPPORT_ROOT.name == 'cec-support', 'CEC_SUPPORT_REQUIRED')
    parents=[parent for parent in (R.parent,R.parents[1])
             if (parent/'CEC-v0-Specification-Pack').is_dir()
             and (parent/'cec-support').is_dir()
             and (parent/'IMPLEMENTATION_PROMPT.md').is_file()]
    need(len(parents)==1 and SUPPORT_ROOT==parents[0]/'cec-support','EXPLICIT_SUPPORT_CHECKOUT_PAIR')
    S = absolute_path(SUPPORT_ROOT/'evidence', 'SUPPORT_EVIDENCE_PATH', must_exist=True)
    EVIDENCE = absolute_path(output, 'OUTPUT_PATH')
    need(EVIDENCE != S and EVIDENCE.is_relative_to(S), 'OUTPUT_MUST_BE_SUPPORT_EVIDENCE_CHILD')
    ROUTE = absolute_path(route_path or EVIDENCE/'ROUTE.json', 'ROUTE_PATH')
    need(ROUTE == EVIDENCE/'ROUTE.json', 'ROUTE_OUTPUT_PATH')
    ROUTE_SHA256 = route_sha256
    TARGET = absolute_path(target_dir, 'TARGET_PATH')
    need(TARGET.is_relative_to(R/'.local') and TARGET != R/'.local', 'TARGET_MUST_BE_LOCAL_CACHE')
    ARTIFACT_W07 = absolute_path(artifact_w07, 'W07_ARTIFACT_PATH')
    ARTIFACT = absolute_path(artifact_w08, 'W08_ARTIFACT_PATH')
    CANDIDATE_W07 = absolute_path(candidate_w07, 'W07_CANDIDATE_PATH')
    CANDIDATE = absolute_path(candidate_w08, 'W08_CANDIDATE_PATH')
    for path in (ARTIFACT_W07, ARTIFACT, CANDIDATE_W07, CANDIDATE):
        need(path != R and path != SUPPORT_ROOT and '..' not in path.parts, 'OUTPUT_PATH_INVALID')
    need(CANDIDATE_W07.is_relative_to(S) and CANDIDATE.is_relative_to(S),
         'CANDIDATES_MUST_BE_SUPPORT_EVIDENCE_CHILDREN')
    need(ARTIFACT_W07.is_relative_to(R/'.local') and ARTIFACT.is_relative_to(R/'.local'),
         'ARTIFACTS_MUST_BE_LOCAL')
    need(CANDIDATE_W07.parent==EVIDENCE and CANDIDATE.parent==EVIDENCE,
         'CANDIDATES_MUST_USE_OUTPUT_ROOT')
    STAGE_EVIDENCE = EVIDENCE/'stages'
    ARCHIVE_COMMITTED = EVIDENCE/'source-committed.tar'
    ARCHIVE_OPERATIONAL = EVIDENCE/'source-operational.tar'

    SOURCE_REVIEW = absolute_path(source_review, 'SOURCE_REVIEW_PATH', must_exist=True) if source_review else None
    SOURCE_REVIEW_SHA = source_review_sha256
    EXTERNAL_MANIFEST = absolute_path(external_manifest, 'EXTERNAL_MANIFEST_PATH', must_exist=True) if external_manifest else None
    EXTERNAL_MANIFEST_SHA = external_manifest_sha256
    GUARD_PATH = absolute_path(guard_candidate, 'GUARD_CANDIDATE_PATH', must_exist=True) if guard_candidate else None
    GUARD_SHA = guard_candidate_sha256
    for path in (SOURCE_REVIEW, EXTERNAL_MANIFEST, GUARD_PATH):
        if path is not None:
            need(path.is_relative_to(S), 'REVIEWED_INPUT_MUST_BE_SUPPORT_EVIDENCE')

    TOOLCHAIN_VERSION = configured_channel(R)
    rustup = shutil.which('rustup')
    cargo_value = absolute_path(cargo, 'CARGO_PATH', must_exist=True) if cargo is not None else None
    if cargo_value is None and rustup is not None:
        try:
            cargo_value = subprocess.check_output(
                [rustup, 'which', 'cargo', '--toolchain', TOOLCHAIN_VERSION],
                cwd=R, text=True, timeout=10).strip()
        except (OSError, subprocess.SubprocessError):
            cargo_value = None
    cargo_value = cargo_value or shutil.which('cargo')
    need(cargo_value is not None, 'CARGO_NOT_FOUND')
    CARGO = absolute_path(cargo_value, 'CARGO_PATH', must_exist=True)
    TOOLROOT = CARGO.parent
    rustc_version = subprocess.check_output([str(TOOLROOT/'rustc'), '--version'], text=True, timeout=10).strip()
    cargo_version = subprocess.check_output([str(CARGO), '--version'], text=True, timeout=10).strip()
    need(cargo_version.startswith('cargo '+TOOLCHAIN_VERSION) and
         rustc_version.startswith('rustc '+TOOLCHAIN_VERSION), 'SELECTED_TOOLCHAIN_MISMATCH')
    config_text = (R/'.cargo/config.toml').read_text()
    clang_match = re.search(r'CLANG_PATH\s*=\s*\{[^}]*value\s*=\s*["\']([^"\']+)', config_text)
    need(clang_match is not None, 'CLANG_CONFIG_MISSING')
    clang_path = Path(clang_match.group(1))
    configured_clang = clang_path if clang_path.is_absolute() else R/clang_path
    need(configured_clang.is_absolute() and configured_clang.resolve(strict=True).is_file(), 'CLANG_PATH')
    CLANG = configured_clang.resolve(strict=True)
    clang_version = subprocess.check_output([str(CLANG), '--version'], text=True, timeout=10).splitlines()[0]
    major_match = re.search(r'clang version ([0-9]+)', clang_version)
    need(major_match is not None, 'CLANG_VERSION')
    LIBCLANG = Path('/usr/lib/llvm-'+major_match.group(1)+'/lib')
    need(LIBCLANG.is_dir(),'LIBCLANG_DIRECTORY')
    SCHEMA_PYTHON = R/'.local/schema-venv/bin/python'
    SCHEMA_REQUIREMENTS = R/'artifacts/crypto-tooling-locks/schema-requirements.txt'


def add_common_arguments(parser):
    parser.add_argument('--checkout',type=Path,required=True)
    parser.add_argument('--support',type=Path,required=True)
    parser.add_argument('--route',type=Path,required=True)
    parser.add_argument('--route-sha256',required=True)
    parser.add_argument('--output',type=Path,required=True,
                        help='private support evidence root containing ROUTE.json and stages/')
    parser.add_argument('--target-dir',type=Path,required=True)
    parser.add_argument('--artifact-w07',type=Path,required=True)
    parser.add_argument('--artifact-w08',type=Path,required=True)
    parser.add_argument('--candidate-w07',type=Path,required=True)
    parser.add_argument('--candidate-w08',type=Path,required=True)
    parser.add_argument('--source-view-binding',type=Path)
    parser.add_argument('--source-view-binding-sha256')
    parser.add_argument('--cargo',type=Path,
                        help='selected Cargo executable; defaults to the checkout rust-toolchain.toml')
    return parser


def configure_arguments(args):
    return configure(args.checkout,args.support,args.output,args.target_dir,
                     args.artifact_w07,args.artifact_w08,args.candidate_w07,args.candidate_w08,
                     route_path=args.route,route_sha256=args.route_sha256,cargo=args.cargo,
                     source_view_binding=args.source_view_binding,
                     source_view_binding_sha256=args.source_view_binding_sha256)


def sha(raw): return hashlib.sha256(raw).hexdigest()
def digest(value): return type(value) is str and re.fullmatch('[0-9a-f]{64}',value) is not None
def encoded(value): return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
def file_hash(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda:stream.read(1024**2),b''): h.update(chunk)
    return h.hexdigest()


def ref(path):
    path=Path(path); need(path.is_absolute() and path.resolve(strict=True)==path and path.is_file() and not path.is_symlink(),'CANONICAL_FILE')
    st=path.stat();return {'path':str(path),'sha256':file_hash(path),'bytes':st.st_size}


def read_ref(row,base=None):
    if base is None: base=S
    need(type(row) is dict and set(row)=={'path','sha256'} and digest(row['sha256']),'REF_FIELDS')
    path=Path(row['path']);need(path.is_absolute() and path.is_relative_to(base) and path.resolve(strict=True)==path,'REF_SCOPE')
    need(file_hash(path)==row['sha256'],'REF_HASH')
    return json.loads(path.read_bytes())


def path_at(value,base):
    path=Path(value);need(path.is_absolute() and path.is_relative_to(base) and '..' not in path.parts,'PATH_SCOPE')
    need(path.resolve(strict=False)==path,'PATH_CANONICAL')
    return path


def git(*args): return subprocess.check_output(['git','-C',str(R),*args],timeout=90)


def archive_map(raw):
    need(len(raw)<=64*1024**2,'ARCHIVE_BOUND')
    result={}
    with tarfile.open(fileobj=io.BytesIO(raw),mode='r:') as archive:
        for item in archive:
            if item.isdir(): continue
            name=item.name
            need(item.isfile() and name not in result and name and not name.startswith('/')
                 and all(p not in ('','.','..') for p in name.split('/')) and item.size<=16*1024**2,'ARCHIVE_MEMBER')
            result[name]=sha(archive.extractfile(item).read())
    return result


def source_identity_record(status,committed,indexed,working,staged_patch,worktree_patch):
    """Require a clean source with identical committed, indexed, and working AGENTS bytes."""
    need(status==b'','SOURCE_TREE_DIRTY')
    need(staged_patch==b'' and worktree_patch==b'','SOURCE_PATCH_NONEMPTY')
    need(committed==indexed==working,'SOURCE_AGENTS_DIVERGED')
    agents_sha=sha(committed)
    return {'status':'','committed_agents_sha256':agents_sha,
        'index_agents_sha256':sha(indexed),'worktree_agents_sha256':sha(working),
        'staged_patch_sha256':sha(staged_patch),'worktree_patch_sha256':sha(worktree_patch)}


def current_source_identity():
    status=git('status','--porcelain=v1','--untracked-files=all','--ignore-submodules=none')
    need(status==b'','SOURCE_TREE_DIRTY')
    committed=git('show','HEAD:AGENTS.md')
    indexed=git('show',':AGENTS.md')
    working=(R/'AGENTS.md').read_bytes()
    staged_patch=git('diff','--cached','--binary')
    worktree_patch=git('diff','--binary')
    record=source_identity_record(status,committed,indexed,working,staged_patch,worktree_patch)
    return record,committed,indexed,working,staged_patch,worktree_patch


def validate_clean_source_maps(source,operational,source_map_sha256):
    need(source==operational,'CLEAN_SOURCE_MAP_REQUIRED')
    actual=sha(encoded(source))
    need(source_map_sha256==actual,'SOURCE_MAP_DIGEST')
    return actual


def formal_source_view(route):
    """Authenticate delivery using the route-pinned wrapper, without projection."""
    need(route.get('schema')==ROUTE_V2,'FORMAL_SOURCE_VIEW_ROUTE')
    row=route.get('source_view')
    need(type(row) is dict and set(row)=={'path','sha256'} and digest(row['sha256'])
         and row==SOURCE_VIEW_REFERENCE,'FORMAL_SOURCE_VIEW_EXPLICIT_REFERENCE')
    path=absolute_path(row['path'],'FORMAL_SOURCE_VIEW_REFERENCE_PATH',must_exist=True)
    need(path.is_relative_to(R/'.local') or path.is_relative_to(S),
         'FORMAL_SOURCE_VIEW_REFERENCE_SCOPE')
    wrapper_path=R/'scripts/cec-ram-only.py'
    need(wrapper_path.resolve(strict=True)==wrapper_path and not wrapper_path.is_symlink(),
         'FORMAL_SOURCE_VIEW_WRAPPER_PATH')
    raw=wrapper_path.read_bytes()
    need(len(raw)<=512*1024 and sha(raw)==route['source_sha256'].get('scripts/cec-ram-only.py'),
         'FORMAL_SOURCE_VIEW_WRAPPER_PIN')
    # Execute only the exact authenticated wrapper bytes; its validator retains
    # location, ownership, inode, full census, archive and wrapper self-pin guards.
    wrapper=types.ModuleType('cec_formal_source_view_wrapper')
    wrapper.__file__=str(wrapper_path)
    exec(compile(raw,str(wrapper_path),'exec'),wrapper.__dict__)
    binding=wrapper.validate_source_view(path,row['sha256'],inside=True)
    return validate_formal_source_view_binding(route,binding)


def validate_formal_source_view_binding(route,binding):
    fields={'schema','state','purpose','issuer','source_commit','source_tree','source_count',
            'source_sha256','source_map_sha256','operational_source_archive','operational_source_view'}
    need(type(binding) is dict and set(binding)==fields
         and binding['schema']==FORMAL_VIEW_SCHEMA
         and binding['state']=='REVIEWED_FORMAL_QUALIFICATION_SOURCE_ONLY'
         and binding['purpose']=='fixed-nineteen-stage-public-qualification',
         'FORMAL_SOURCE_VIEW_AUTHORITY')
    need(binding['issuer']==route['source_review'] and binding['source_commit']==route['source_commit']
         and binding['source_tree']==route['source_tree'] and binding['source_count']==route['source_count']
         and binding['source_sha256']==route['source_sha256']
         and binding['source_map_sha256']==route['source_map_sha256']
         and binding['operational_source_archive']['sha256']==route['source_archive']['sha256'],
         'FORMAL_SOURCE_VIEW_SOURCE_JOIN')
    issuer=read_ref(binding['issuer'])
    need(issuer.get('schema')=='cec-current-source-review-v1'
         and issuer.get('scope')=='SOURCE_QUALIFICATION_ONLY'
         and issuer.get('source_commit')==binding['source_commit']
         and issuer.get('source_tree')==binding['source_tree']
         and issuer.get('source_map_sha256')==binding['source_map_sha256']
         and all(type(issuer.get(key)) is str and issuer[key].startswith('PASS:')
                 for key in ('review_result','primary_review')),'FORMAL_SOURCE_VIEW_ISSUER')
    return binding


def source_view_argv():
    if SOURCE_VIEW_REFERENCE is None:
        return []
    return ['--source-view-binding',SOURCE_VIEW_REFERENCE['path'],
            '--source-view-binding-sha256',SOURCE_VIEW_REFERENCE['sha256']]


def route_shape(value):
    fields={'schema','source_root','source_commit','source_tree','source_count','source_sha256',
            'source_map_sha256','source_archive','operational_source_sha256','operational_archive','overlay_paths',
            'target','artifact_root','artifact_root_w07','candidate_root','candidate_root_w07',
            'stage_evidence_root','external_images',
            'source_identity','external_manifest','guard_candidate','source_review','toolchain','resources'}
    v2=type(value) is dict and value.get('schema')==ROUTE_V2
    if v2: fields.add('source_view')
    need(type(value) is dict and set(value)==fields
         and value['schema'] in ('cec-w07-w08-successor-route-v1',ROUTE_V2),'ROUTE_FIELDS')
    if v2:
        formal_source_view(value)
    else:
        need(SOURCE_VIEW_REFERENCE is None,'V1_SOURCE_VIEW_FORBIDDEN')
    need(value['source_root']==str(R) and re.fullmatch('[0-9a-f]{40}',value['source_commit'])
         and re.fullmatch('[0-9a-f]{40}',value['source_tree']),'ROUTE_SOURCE')
    files=value['source_sha256'];oper=value['operational_source_sha256']
    need(type(files) is dict and type(oper) is dict and type(value['source_count']) is int
         and 1<=value['source_count']==len(files)<=1024 and set(files)==set(oper),'ROUTE_SOURCE_MAP')
    for name,pin in files.items():
        need(type(name) is str and name and not name.startswith('/') and all(x not in ('','.','..') for x in name.split('/'))
             and not name.startswith('.local/') and digest(pin) and digest(oper[name]),'ROUTE_SOURCE_PATH')
    need(REQUIRED_COMBINED_PATHS<=set(files),'COMBINED_FULL_SOURCE_REQUIRED')
    validate_clean_source_maps(files,oper,value['source_map_sha256'])
    need('AGENTS.md' in files and value['overlay_paths']==[],'CLEAN_SOURCE_MAP_REQUIRED')
    agents_sha=files['AGENTS.md']
    expected_identity={'status':'','committed_agents_sha256':agents_sha,
        'index_agents_sha256':agents_sha,'worktree_agents_sha256':agents_sha,
        'staged_patch_sha256':EMPTY_SHA256,'worktree_patch_sha256':EMPTY_SHA256}
    need(value['source_identity']==expected_identity,'CLEAN_SOURCE_IDENTITY_FIELDS')
    for k in ('source_archive','operational_archive'):
        need(type(value[k]) is dict and set(value[k])=={'path','sha256'} and digest(value[k]['sha256']),'ARCHIVE_REF')
        path_at(value[k]['path'],S)
    need(value['source_archive']['path']==str(ARCHIVE_COMMITTED)
         and value['operational_archive']['path']==str(ARCHIVE_OPERATIONAL)
         and value['target']==str(TARGET) and value['artifact_root']==str(ARTIFACT)
         and value['artifact_root_w07']==str(ARTIFACT_W07)
         and value['candidate_root']==str(CANDIDATE)
         and value['candidate_root_w07']==str(CANDIDATE_W07)
         and value['stage_evidence_root']==str(STAGE_EVIDENCE),'ROUTE_OUTPUTS')
    need(type(value['external_images']) is dict and set(value['external_images'])=={'engine','helper','engine_guard'}
         and type(value['guard_candidate']) is dict and set(value['guard_candidate'])=={'path','sha256'}
         and type(value['external_manifest']) is dict and set(value['external_manifest'])=={'path','sha256'}
         and type(value['source_review']) is dict and set(value['source_review'])=={'path','sha256'},'EXTERNAL_FIELDS')
    for row in (value['external_manifest'],value['guard_candidate'],value['source_review']):
        need(digest(row['sha256']) and path_at(row['path'],S),'SUPPORT_REF')
    if EXTERNAL_MANIFEST is not None:
        need(value['external_manifest']=={'path':str(EXTERNAL_MANIFEST),'sha256':EXTERNAL_MANIFEST_SHA},
             'EXTERNAL_MANIFEST_INPUT')
    if GUARD_PATH is not None:
        need(value['guard_candidate']=={'path':str(GUARD_PATH),'sha256':GUARD_SHA},'GUARD_INPUT')
    if SOURCE_REVIEW is not None:
        need(value['source_review']=={'path':str(SOURCE_REVIEW),'sha256':SOURCE_REVIEW_SHA},'SOURCE_REVIEW_INPUT')
    review=read_ref(value['source_review'])
    need(review.get('schema')=='cec-current-source-review-v1'
         and review.get('source_commit')==value['source_commit']
         and review.get('source_tree')==value['source_tree']
         and review.get('source_map_sha256')==value['source_map_sha256']
         and type(review.get('review_result')) is str and review['review_result'].startswith('PASS:')
         and type(review.get('primary_review')) is str and review['primary_review'].startswith('PASS:'),
         'CURRENT_SOURCE_REVIEW_REQUIRED')
    manifest=read_ref(value['external_manifest'])
    need(type(manifest.get('retained_images')) is dict
         and {name:manifest['retained_images'][name] for name in ('engine','helper','engine_guard')}
             ==value['external_images'],'EXTERNAL_MANIFEST_JOIN')
    for role,row in value['external_images'].items():
        need(type(row) is dict and set(row)=={'path','sha256','bytes'} and digest(row['sha256'])
             and type(row['bytes']) is int and 4<=row['bytes']<=1024**3,'EXTERNAL_IMAGE')
        image_path=Path(row['path'])
        need(image_path.is_absolute() and image_path.is_relative_to(R/'.local')
             and image_path.name==role,'EXTERNAL_ORIGIN')
    need(value['toolchain']=={'version':TOOLCHAIN_VERSION,'cargo':str(CARGO),'rustc':str(TOOLROOT/'rustc'),
                              'rustdoc':str(TOOLROOT/'rustdoc'),
                              'clang':str(CLANG)},'TOOLCHAIN_ROUTE')
    need(value['resources']=={'cpus':'0-3','memory_gib':16,'cargo_jobs':4,'rayon_threads':2},'RESOURCE_ROUTE')
    return value


def load_route():
    need(digest(ROUTE_SHA256),'ROOT_ROUTE_NOT_PINNED')
    need(ROUTE.is_file() and not ROUTE.is_symlink() and file_hash(ROUTE)==ROUTE_SHA256,'ROOT_ROUTE_HASH')
    return route_shape(json.loads(ROUTE.read_bytes()))


def source_check(route):
    if route['schema']==ROUTE_V2: formal_source_view(route)
    need(git('rev-parse','HEAD').decode().strip()==route['source_commit']
         and git('rev-parse','HEAD^{tree}').decode().strip()==route['source_tree'],'EXACT_COMMIT_TREE')
    identity,committed,indexed,working,staged_patch,worktree_patch=current_source_identity()
    need(identity==route['source_identity'],'SOURCE_IDENTITY_CHANGED')
    need(sha(committed)==sha(indexed)==sha(working)==route['source_sha256']['AGENTS.md']
         and staged_patch==worktree_patch==b'','SOURCE_AGENTS_OR_PATCH_CHANGED')
    names=git('ls-files','-z').decode().rstrip('\0').split('\0')
    need(len(names)==route['source_count'] and set(names)==set(route['source_sha256']),'FULL_TRACKED_CENSUS')
    for name,pin in route['operational_source_sha256'].items():
        path=R/name;need(path.resolve(strict=True)==path and file_hash(path)==pin,'OPERATIONAL_FILE_CHANGED')
    raw=git('archive','--format=tar',route['source_commit'])
    need(sha(raw)==route['source_archive']['sha256'] and archive_map(raw)==route['source_sha256'],'COMMITTED_ARCHIVE')
    need(sha(git('show','HEAD:AGENTS.md'))==route['source_sha256']['AGENTS.md'],
         'COMMITTED_AGENTS_CHANGED')
    committed_path=Path(route['source_archive']['path'])
    need(committed_path.resolve(strict=True)==committed_path
         and file_hash(committed_path)==sha(raw)
         and archive_map(committed_path.read_bytes())==route['source_sha256'],'RETAINED_COMMITTED_ARCHIVE')
    op_path=Path(route['operational_archive']['path'])
    need(op_path.resolve(strict=True)==op_path,'OPERATIONAL_ARCHIVE_PATH')
    op=op_path.read_bytes()
    need(sha(op)==route['operational_archive']['sha256']==sha(raw)
         and archive_map(op)==route['operational_source_sha256']==route['source_sha256']
         and op==raw,'CLEAN_OPERATIONAL_ARCHIVE')
    return {'commit':route['source_commit'],'tree':route['source_tree'],'count':route['source_count'],
            'source_map_sha256':sha(encoded(route['source_sha256'])),
            'operational_map_sha256':sha(encoded(route['operational_source_sha256'])),
            'source_archive_sha256':sha(raw),'operational_archive_sha256':sha(op),
            'source_status':identity['status'],'agents_index_sha256':sha(indexed),
            'agents_worktree_sha256':sha(working),'staged_patch_sha256':sha(staged_patch),
            'worktree_patch_sha256':sha(worktree_patch)}


def public_snapshot_fixture_path(route):
    need(re.fullmatch(r'[0-9a-f]{40}',route.get('source_commit','')) is not None,
         'PUBLIC_FIXTURE_SOURCE_COMMIT')
    return R/PUBLIC_FIXTURE_PARENT/route['source_commit']/PUBLIC_FIXTURE_NAME


def load_public_fixture_module(route):
    path=R/PUBLIC_FIXTURE_MODULE
    expected=route['source_sha256'].get(PUBLIC_FIXTURE_MODULE)
    need(digest(expected) and path.resolve(strict=True)==path and not path.is_symlink(),
         'PUBLIC_FIXTURE_SOURCE_PATH')
    try:
        raw=path.read_bytes()
    except OSError as error:
        raise ValueError('PUBLIC_FIXTURE_SOURCE_READ') from error
    need(sha(raw)==expected,'PUBLIC_FIXTURE_SOURCE_HASH')
    module=types.ModuleType('cec_native_validation_public_fixtures')
    module.__file__=str(path)
    module.__package__=''
    try:
        exec(compile(raw,str(path),'exec'),module.__dict__)
    except Exception as error:
        raise ValueError('PUBLIC_FIXTURE_SOURCE_IMPORT') from error
    need(file_hash(path)==expected,'PUBLIC_FIXTURE_SOURCE_CHANGED_DURING_IMPORT')
    return module,ref(path)


def bound_source_ref(route,path,expected_sha,code):
    path=Path(path)
    need(path.is_absolute() and path.is_relative_to(R) and path.resolve(strict=True)==path
         and not path.is_symlink(),code+'_PATH')
    relative=path.relative_to(R).as_posix()
    need(digest(expected_sha) and route['source_sha256'].get(relative)==expected_sha
         and file_hash(path)==expected_sha,code+'_SOURCE_JOIN')
    return ref(path)


def example_ignored_census_from_bytes(source_data):
    source_files={}
    ignored=[]
    for relative,raw in sorted(source_data.items()):
        need(type(raw) is bytes and len(raw)<=16*1024**2,
             'EXAMPLE_SOURCE_CENSUS_BOUND')
        source_files[relative]=sha(raw)
        try:
            text=raw.decode('utf-8')
        except UnicodeDecodeError:
            raise ValueError('EXAMPLE_SOURCE_CENSUS_ENCODING') from None
        for match in EXAMPLE_IGNORED_ATTRIBUTE.finditer(text):
            function=EXAMPLE_FUNCTION.search(text,match.end())
            need(function is not None,'EXAMPLE_IGNORED_TEST_CENSUS_PARSE')
            ignored.append({'path':relative,'test':function.group(1),
                            'attribute_sha256':sha(match.group(0).encode())})
    expected=[{'path':SNAPSHOT_LIFECYCLE_SOURCE,'test':SNAPSHOT_LIFECYCLE_TEST,
               'attribute_sha256':ignored[0]['attribute_sha256'] if len(ignored)==1 else None}]
    need(ignored==expected,'EXAMPLE_IGNORED_TEST_CENSUS')
    test_names={
        'concurrent_load':'reference::concurrent_driver::workers::snapshot_tests::'+SNAPSHOT_LIFECYCLE_TEST,
        'end_to_end':'concurrent_driver::workers::snapshot_tests::'+SNAPSHOT_LIFECYCLE_TEST,
    }
    return {'schema':SNAPSHOT_LIFECYCLE_CENSUS_SCHEMA,'source_files':source_files,
            'source_map_sha256':sha(encoded(source_files)),'ignored':ignored,
            'test_names':test_names}


def example_ignored_test_census(route):
    prefix='crates/cec-wallet/examples/'
    paths=sorted(path for path in route['source_sha256']
                 if path.startswith(prefix) and path.endswith('.rs'))
    need(paths,'EXAMPLE_SOURCE_CENSUS_EMPTY')
    source_data={}
    for relative in paths:
        path=R/relative
        raw=path.read_bytes()
        need(len(raw)<=16*1024**2 and sha(raw)==route['source_sha256'][relative],
             'EXAMPLE_SOURCE_CENSUS_HASH')
        source_data[relative]=raw
    return example_ignored_census_from_bytes(source_data)


def _private_fixture_directories(path,create):
    local=R/'.local'
    private_parent(local)
    for directory in (path.parent.parent,path.parent):
        if not directory.exists() and create:
            directory.mkdir(mode=0o700)
        need(directory.is_dir(),'PUBLIC_FIXTURE_REQUIRED')
        private_parent(directory)


def public_fixture_source_inputs(route,module,descriptor):
    inputs={}
    fields=(('engine_genesis','engine_genesis_file','engine_genesis_sha256'),
            ('crypto_profile','crypto_profile','crypto_profile_sha256'),
            ('crypto_lock','crypto_lock','crypto_lock_sha256'),
            ('verification_key','verification_key','verification_key_sha256'),
            ('cargo_lock','cargo_lock','cargo_lock_sha256'))
    for name,path_field,hash_field in fields:
        inputs[name]=bound_source_ref(route,descriptor[path_field],descriptor[hash_field],
                                      'PUBLIC_FIXTURE_'+name.upper())
    manifest_path=module.INPUTS/'manifest.json'
    inputs['manifest']=bound_source_ref(route,manifest_path,module.MANIFEST_SHA256,
                                        'PUBLIC_FIXTURE_INPUT_MANIFEST')
    history=Path(descriptor['history_dir'])
    need(history.is_absolute() and history.resolve(strict=True)==history
         and history.is_relative_to(R),'PUBLIC_FIXTURE_HISTORY_PATH')
    rows=[]
    for checkpoint in descriptor['checkpoints']:
        height=checkpoint['height']
        block=history/f'block-{height}.json'
        commit=history/f'commit-{height}.json'
        rows.append({'height':height,
            'block':bound_source_ref(route,block,checkpoint['block_sha256'],
                                     'PUBLIC_FIXTURE_HISTORY_BLOCK'),
            'commit':bound_source_ref(route,commit,checkpoint['commit_sha256'],
                                      'PUBLIC_FIXTURE_HISTORY_COMMIT')})
    inputs['history']={'directory':str(history),'heights':descriptor['history_heights'],
                       'checkpoints':rows}
    need(descriptor['history_heights']==module.HISTORY_HEIGHTS
         and [row['height'] for row in rows]==module.CHECKPOINT_HEIGHTS,
         'PUBLIC_FIXTURE_HISTORY_HEIGHTS')
    return {'schema':PUBLIC_FIXTURE_INPUT_SCHEMA,
            'expected_config_hash':descriptor['expected_config_hash'],'files':inputs}


def public_snapshot_fixture(route,*,create=False):
    """Generate/read the deterministic public fixture and bind every input to source."""
    module,producer=load_public_fixture_module(route)
    helper=route.get('external_images',{}).get('helper')
    need(type(helper) is dict and set(helper)=={'path','sha256','bytes'}
         and ref(Path(helper['path']))==helper and Path(helper['path']).stat().st_mode&0o111,
         'PUBLIC_FIXTURE_HELPER_JOIN')
    path=public_snapshot_fixture_path(route)
    _private_fixture_directories(path,create)
    try:
        if create:
            module.create_snapshot_descriptor(str(helper['path']),str(path))
        descriptor=module.validate_descriptor(str(path))
    except module.FixtureError as error:
        code=error.args[0] if error.args and type(error.args[0]) is str else 'PUBLIC_FIXTURE_INVALID'
        raise ValueError(code) from None
    need(file_hash(R/PUBLIC_FIXTURE_MODULE)==producer['sha256'],
         'PUBLIC_FIXTURE_SOURCE_CHANGED_DURING_USE')
    fixture_ref=ref(path)
    need(stat.S_IMODE(path.stat().st_mode)==0o600 and path.stat().st_uid==os.getuid(),
         'PUBLIC_FIXTURE_FILE_MODE')
    inputs=public_fixture_source_inputs(route,module,descriptor)
    census=example_ignored_test_census(route)
    return {'schema':PUBLIC_FIXTURE_SCHEMA,'source_commit':route['source_commit'],
            'fixture':fixture_ref,'producer':producer,
            'helper':helper,'descriptor':descriptor,'source_inputs':inputs,
            'ignored_test_census':census}


def validate_public_snapshot_fixture(route,binding):
    current=public_snapshot_fixture(route,create=False)
    need(binding==current,'PUBLIC_FIXTURE_BINDING')
    return current


def vm_swap_kib(status_text):
    matches=re.findall(r'(?m)^VmSwap:\s+([0-9]+)\s+kB\s*$',status_text)
    need(len(matches)==1,'PROC_VMSWAP_FIELD')
    return int(matches[0])


def validate_process_tree_observation(value):
    need(type(value) is dict and set(value)=={'process_count','vm_swap_kib_by_process',
         'total_vm_swap_kib','max_vm_swap_kib'},'PROCESS_TREE_SWAP_FIELDS')
    values=value['vm_swap_kib_by_process']
    need(type(value['process_count']) is int and 1<=value['process_count']<=4096
         and type(values) is list and len(values)==value['process_count']
         and all(type(swap) is int and 0<=swap<=1024**3 for swap in values)
         and type(value['total_vm_swap_kib']) is int and type(value['max_vm_swap_kib']) is int
         and value['total_vm_swap_kib']==sum(values)
         and value['max_vm_swap_kib']==max(values,default=0)
         and value['total_vm_swap_kib']==0 and value['max_vm_swap_kib']==0,
         'PROCESS_TREE_SWAP_NONZERO_OR_INCOMPLETE')
    return value


def cgroup_process_tree_swap(cg):
    processes=set();directories=0
    def walk_error(error): raise ValueError('CGROUP_CENSUS_READ') from error
    for root,subdirs,files in os.walk(cg,topdown=True,onerror=walk_error,followlinks=False):
        directories+=1
        need(directories<=512,'CGROUP_DIRECTORY_BOUND')
        root_path=Path(root)
        for name in subdirs:
            need(not (root_path/name).is_symlink(),'CGROUP_SYMLINK')
        if 'cgroup.procs' not in files: continue
        path=root_path/'cgroup.procs'
        raw=path.read_bytes()
        need(len(raw)<=64*1024,'CGROUP_PROCS_BOUND')
        for item in raw.splitlines():
            need(item.isdigit() and 1<=int(item)<=2**31-1,'CGROUP_PID_FORMAT')
            processes.add(int(item))
        need(len(processes)<=4096,'CGROUP_PROCESS_BOUND')
    need(os.getpid() in processes,'CURRENT_PROCESS_NOT_IN_CGROUP_CENSUS')
    swap_values=[]
    for pid in sorted(processes):
        status=(Path('/proc')/str(pid)/'status').read_text()
        swap_values.append(vm_swap_kib(status))
    return validate_process_tree_observation({'process_count':len(processes),
        'vm_swap_kib_by_process':swap_values,'total_vm_swap_kib':sum(swap_values),
        'max_vm_swap_kib':max(swap_values,default=0)})


def guard(route, *, fresh_execution=False):
    global RESOURCE_POLICY
    if fresh_execution:
        if RESOURCE_POLICY is None:
            RESOURCE_POLICY = load_policy(support=SUPPORT_ROOT)
        # Retained qualification/freeze validates evidence, without selecting a
        # fresh workload. Only actual stage execution admits today's policy.
        require_fixed_budget(RESOURCE_POLICY, cargo_jobs=4, rayon_threads=2, cpu_threads=4)
    need(os.sched_getaffinity(0)==set(range(4)),'CPU_GUARD')
    cgroup=Path('/proc/self/cgroup').read_text().strip().split('::',1)
    need(len(cgroup)==2 and cgroup[1].startswith('/') and '..' not in Path(cgroup[1]).parts,
         'CGROUP_PATH')
    cg=Path('/sys/fs/cgroup')/cgroup[1].lstrip('/')
    need((cg/'memory.max').read_text().strip()==str(16*1024**3),'MEMORY_GUARD')
    need(all((cg/n).read_text().strip()=='0' for n in ('memory.swap.max','memory.swap.current','memory.swap.peak')),'ZERO_SWAP')
    tree=cgroup_process_tree_swap(cg)
    result = {'cpus':list(range(4)),'memory_max_bytes':16*1024**3,'swap_bytes':0,
              'process_tree_swap':tree}
    if fresh_execution:
        result['resource_policy'] = RESOURCE_POLICY
    return result


def tool_snapshot(route):
    paths={'cargo':CARGO,'rustc':TOOLROOT/'rustc','rustdoc':TOOLROOT/'rustdoc',
           'rustfmt':TOOLROOT/'rustfmt','clippy-driver':TOOLROOT/'clippy-driver',
           'clang':CLANG}
    result={}
    for name,path in paths.items():
        row=ref(path.resolve(strict=True));row['invocation_path']=str(path)
        row['version']=subprocess.check_output([str(path),'--version'],text=True,timeout=10).strip()
        result[name]=row
    need(result['cargo']['version'].startswith('cargo '+TOOLCHAIN_VERSION)
         and result['rustc']['version'].startswith('rustc '+TOOLCHAIN_VERSION),'SELECTED_TOOLCHAIN_VERSION')
    result['libclang']={'configured_directory':str(LIBCLANG),'exists':LIBCLANG.is_dir()}
    requirements=dict(line.split('==',1) for line in SCHEMA_REQUIREMENTS.read_text().splitlines() if line)
    need(set(requirements)=={'attrs','jsonschema','jsonschema-specifications','referencing','rpds-py','typing_extensions'},'SCHEMA_DEPENDENCY_CENSUS')
    observed=json.loads(subprocess.check_output([str(SCHEMA_PYTHON),'-B','-c',
        'import importlib.metadata as m,json,sys; print(json.dumps({n:m.version(n) for n in sys.argv[1:]}))',
        *sorted(requirements)],text=True,timeout=10))
    need(observed==requirements,'SCHEMA_DEPENDENCY_VERSIONS')
    python=ref(SCHEMA_PYTHON.resolve(strict=True));python['invocation_path']=str(SCHEMA_PYTHON)
    python['version']=subprocess.check_output([str(SCHEMA_PYTHON),'--version'],text=True,timeout=10).strip()
    python['requirements']=ref(SCHEMA_REQUIREMENTS);python['installed_versions']=observed
    python['venv_config']=ref(R/'.local/schema-venv/pyvenv.cfg')
    result['schema_python']=python
    return result


def cargo_argv(route,stage,public_fixture_path=None):
    if stage=='examples-public':
        expected=public_snapshot_fixture_path(route)
        selected_path=expected if public_fixture_path is None else Path(public_fixture_path)
        need(selected_path==expected and selected_path.is_absolute(),
             'PUBLIC_FIXTURE_COMMAND_PATH')
    else:
        need(public_fixture_path is None,'PUBLIC_FIXTURE_COMMAND_SCOPE')
        selected_path=None
    packages=['-p','cec-node','-p','cec-wallet','-p','cec-lab']
    selected=['--bins','--example','concurrent_load','--example','end_to_end']
    examples=['-p','cec-wallet','--example','concurrent_load','--example','end_to_end']
    common=['--locked','--offline']
    commands={
      'format':[str(CARGO),'fmt','--all','--','--check'],
      'check':[str(CARGO),'check',*common,*packages,*selected],
      'node-check':[str(CARGO),'check',*common,'-p','cec-node','--lib','--tests'],
      'clippy':[str(CARGO),'clippy',*common,*packages,*selected,'--','-D','warnings'],
      'node-clippy':[str(CARGO),'clippy',*common,'-p','cec-node','--lib','--tests','--','-D','warnings'],
      'release':[str(CARGO),'build','--release',*common,'--message-format=json-render-diagnostics',*packages,*selected],
      'node-no-run':[str(CARGO),'test','--release',*common,'--message-format=json-render-diagnostics','-p','cec-node','--lib','--no-run'],
      'node-public':[str(CARGO),'test','--release',*common,'-p','cec-node','--lib','w08_gate::','--','--test-threads=1','--skip','w08_gate::native_entry'],
      'examples-public':[str(CARGO),'test','--release',*common,'--message-format=json-render-diagnostics',*examples,'--','--test-threads=1','--include-ignored'],
      'python-release':[str(SCHEMA_PYTHON),'-B','crates/cec-lab/tests/w08_release_contract.py'],
      'python-namespace':[str(SCHEMA_PYTHON),'-B','-c',NAMESPACE_SUITE_RUNNER],
      **{stage:[str(SCHEMA_PYTHON),'-B',path] for stage,path in W07_PUBLIC.items()}}
    need(stage in commands,'STAGE_NAME')
    env=['env','CEC_W07_SNAPSHOT_FIXTURE='+str(selected_path or ''),
         'PATH='+str(TOOLROOT)+':/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
         'RUSTC='+str(TOOLROOT/'rustc'),'RUSTDOC='+str(TOOLROOT/'rustdoc'),'RUSTFLAGS=',
         'CARGO_ENCODED_RUSTFLAGS=','RUSTUP_TOOLCHAIN='+TOOLCHAIN_VERSION,'CARGO_BUILD_JOBS=4',
         'RAYON_NUM_THREADS=2','CARGO_NET_OFFLINE=true','CARGO_TARGET_DIR='+route['target'],
         'CLANG_PATH='+route['toolchain']['clang'],'LIBCLANG_PATH='+str(LIBCLANG)]
    return env+commands[stage]


def build_common_argv():
    return ['--checkout',str(R),'--support',str(SUPPORT_ROOT),'--route',str(ROUTE),
            '--route-sha256',str(ROUTE_SHA256),'--output',str(EVIDENCE),
            '--target-dir',str(TARGET),'--artifact-w07',str(ARTIFACT_W07),
            '--artifact-w08',str(ARTIFACT),'--candidate-w07',str(CANDIDATE_W07),
            '--candidate-w08',str(CANDIDATE),'--cargo',str(CARGO),*source_view_argv()]


def operation_argv(action, qualification=None, qualification_sha256=None):
    """Return the canonical bounded command for formal qualification or freeze."""
    need(action in ('qualify','freeze'),'FORMAL_ACTION')
    need(digest(ROUTE_SHA256) and ROUTE is not None and ROUTE.is_file()
         and file_hash(ROUTE)==ROUTE_SHA256,'FORMAL_ROUTE_PIN')
    timeout = 300 if action == 'qualify' else 600
    command = ['python3','-B',str(R/'scripts/cec-ram-only.py'),
        '--label','nv-'+action,'--timeout',str(timeout),'--memory-gib','16','--cpus','0-3',*source_view_argv(),'--',
        '/usr/bin/python3','-B',str(HERE/'build.py'),*build_common_argv(),action]
    if action == 'freeze':
        qpath=absolute_path(qualification,'FREEZE_QUALIFICATION_PATH',must_exist=True)
        need(qpath==STAGE_EVIDENCE/'QUALIFICATION.json' and digest(qualification_sha256)
             and file_hash(qpath)==qualification_sha256,'FREEZE_QUALIFICATION_REF')
        command.extend(['--qualification',str(qpath),'--qualification-sha256',qualification_sha256])
    else:
        need(qualification is None and qualification_sha256 is None,'QUALIFY_ARGUMENTS')
    return command


def receipt_argv(stage):
    need(stage in STAGES,'STAGE_NAME')
    return ['python3','-B',str(R/'scripts/cec-ram-only.py'),'--label','combined-canonical-'+stage,
            '--timeout',str(TIMEOUT[stage]),'--memory-gib','16','--cpus','0-3',*source_view_argv(),'--',
            '/usr/bin/python3','-B',str(HERE/'build.py'),*build_common_argv(),'stage',stage]


def select_rows(text,stage,route):
    if stage not in SELECTED: return {}
    rows=[];finished=[]
    for line in text.splitlines():
        if not line.startswith('{'):continue
        obj=json.loads(line)
        if obj.get('reason')=='compiler-artifact':rows.append(obj)
        elif obj.get('reason')=='build-finished':finished.append(obj)
    need(finished==[{'reason':'build-finished','success':True}],'CARGO_FINISHED')
    out={}
    for role,(name,kind,crate,is_test) in SELECTED[stage].items():
        found=[row for row in rows if row.get('target',{}).get('name')==name
               and row['target'].get('kind')==[kind] and row.get('profile',{}).get('test') is is_test]
        need(len(found)==1,'UNIQUE_CARGO_ROW_'+role)
        row=found[0]
        src= R/'crates'/crate/('src/lib.rs' if role=='node' else
            'src/bin/wallet.rs' if role=='wallet' else
            'src/main.rs' if kind=='bin' else 'examples/'+name+'.rs')
        need(row.get('target',{}).get('src_path')==str(src)
             and row.get('manifest_path')==str(R/'crates'/crate/'Cargo.toml')
             and row.get('features')==[] and row.get('profile',{}).get('opt_level')=='3'
             and type(row.get('fresh')) is bool,'EXACT_CARGO_ORIGIN_'+role)
        image=Path(row.get('executable') or '')
        need(image.is_absolute() and image.is_relative_to(Path(route['target'])/'release')
             and image.resolve(strict=True)==image,'CARGO_TARGET_IMAGE_'+role)
        need(image.stat().st_mode&0o111,'EXECUTABLE_CARGO_IMAGE_'+role)
        out[role]={'compiler_artifact':row,'image':ref(image)}
        need(4<=out[role]['image']['bytes']<=1024**3,'IMAGE_SIZE_'+role)
    return out


def stage(route,name):
    need(name in STAGES and Path.cwd()==R,'STAGE_CWD_NAME')
    before_guard=guard(route, fresh_execution=True);before=source_check(route);tools=tool_snapshot(route)
    envelope = cpu_envelope(RESOURCE_POLICY)
    apply_cpu_envelope(envelope, RESOURCE_POLICY)
    before_guard["cpu_envelope"] = envelope
    runner=ref(Path(__file__))
    private_parent(Path(route['target']).parent)
    public_fixture=public_snapshot_fixture(route,create=True) if name=='examples-public' else None
    fixture_path=public_fixture['fixture']['path'] if public_fixture is not None else None
    command=cargo_argv(route,name,fixture_path)
    print(json.dumps({'schema':'cec-w07-w08-direct-stage-v1','phase':'before','stage':name,'source':before,
                      'tools':tools,'runner':runner,'command':command,'public_fixture':public_fixture,
                      'guard':before_guard},sort_keys=True),flush=True)
    proc=subprocess.Popen(command,cwd=R,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    output=bytearray()
    try:
        for line in iter(proc.stdout.readline,b''):
            output.extend(line);need(len(output)<=64*1024**2,'STAGE_LOG_BOUND')
            sys.stdout.buffer.write(line);sys.stdout.flush()
        code=proc.wait()
    finally:
        proc.stdout.close()
        if proc.poll() is None:proc.terminate();proc.wait(timeout=10)
    need(code==0,'STAGE_EXIT_'+str(code))
    selected=select_rows(output.decode(),name,route)
    after=source_check(route)
    after_fixture=validate_public_snapshot_fixture(route,public_fixture) if name=='examples-public' else None
    need(before==after and tools==tool_snapshot(route) and runner==ref(Path(__file__)),'STAGE_SOURCE_TOOL_DRIFT')
    need(public_fixture==after_fixture,'PUBLIC_FIXTURE_STAGE_DRIFT')
    after_guard=guard(route, fresh_execution=True)
    print(json.dumps({'schema':'cec-w07-w08-direct-stage-v1','phase':'after','stage':name,'source':after,
                      'tools':tools,'runner':runner,'selected':selected,'cargo_output_sha256':sha(bytes(output)),
                      'exit_code':0,'public_fixture':after_fixture,'guard':after_guard},sort_keys=True),flush=True)


def closed_unit(unit,stage):
    need(stage in STAGES,'STAGE_NAME')
    expected=r'cec-ram-combined-canonical-'+re.escape(stage)+r'-[0-9a-f]{8}\.service'
    need(type(unit) is str and re.fullmatch(expected,unit),'STAGE_UNIT')
    output=subprocess.check_output(['systemctl','--user','show',unit,
        '--property=MainPID,ControlGroup,ActiveState,SubState'],text=True,timeout=10)
    row=dict(line.split('=',1) for line in output.splitlines() if '=' in line)
    need(row=={'MainPID':'0','ControlGroup':'','ActiveState':'inactive','SubState':'dead'},'UNIT_NOT_CLOSED')
    return {'unit':unit,**row}


def summary_rows(text):
    regex=r'test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out; finished in [0-9.]+s'
    return [tuple(map(int,m.groups())) for m in re.finditer(regex,text)]


def public_results(name,text,selected,public_fixture=None):
    if name=='node-public':
        names=re.findall(r'^test (w08_gate::[^ ]+) \.\.\. ok$',text,re.MULTILINE)
        summaries=summary_rows(text)
        need(len(summaries)==1 and summaries[0][0]==len(names)>0
             and summaries[0][1:4]==(0,0,0) and len(names)==len(set(names))
             and 'w08_gate::native_entry' not in names,'NODE_PUBLIC_TESTS')
        return {'passed':len(names),'names':names,'summary':list(summaries[0])}
    if name=='examples-public':
        fixture_ref=public_fixture.get('fixture') if type(public_fixture) is dict else None
        census=public_fixture.get('ignored_test_census') if type(public_fixture) is dict else None
        ignored_rows=census.get('ignored') if type(census) is dict else None
        ignored_row=ignored_rows[0] if type(ignored_rows) is list and len(ignored_rows)==1 else None
        expected_test_names={
            'concurrent_load':'reference::concurrent_driver::workers::snapshot_tests::'+SNAPSHOT_LIFECYCLE_TEST,
            'end_to_end':'concurrent_driver::workers::snapshot_tests::'+SNAPSHOT_LIFECYCLE_TEST}
        need(type(public_fixture) is dict and set(public_fixture)=={
                'schema','source_commit','fixture','producer','helper','descriptor',
                'source_inputs','ignored_test_census'}
             and public_fixture.get('schema')==PUBLIC_FIXTURE_SCHEMA
             and re.fullmatch(r'[0-9a-f]{40}',public_fixture['source_commit']) is not None
             and type(fixture_ref) is dict and set(fixture_ref)=={'path','sha256','bytes'}
             and fixture_ref.get('path')==str(
                 public_snapshot_fixture_path({'source_commit':public_fixture['source_commit']}))
             and digest(fixture_ref.get('sha256'))
             and type(fixture_ref.get('bytes')) is int and fixture_ref['bytes']>0
             and type(census) is dict and census.get('schema')==SNAPSHOT_LIFECYCLE_CENSUS_SCHEMA
             and census.get('test_names')==expected_test_names
             and type(census.get('source_files')) is dict
             and digest(census.get('source_map_sha256'))
             and census['source_map_sha256']==sha(encoded(census['source_files']))
             and type(ignored_row) is dict and set(ignored_row)=={
                 'path','test','attribute_sha256'}
             and ignored_row.get('path')==SNAPSHOT_LIFECYCLE_SOURCE
             and ignored_row.get('test')==SNAPSHOT_LIFECYCLE_TEST
             and digest(ignored_row.get('attribute_sha256')),
             'PUBLIC_FIXTURE_RESULT_JOIN')
        result={}
        for example,role in [('concurrent_load','concurrent_tests'),('end_to_end','sequential_tests')]:
            regex=r'Running unittests examples/'+example+r'\.rs \(([^)]+)\)(.*?)test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out;'
            matches=re.findall(regex,text,re.S)
            need(len(matches)==1,'EXAMPLE_SUITE_'+example)
            image,body,*counts=matches[0];passed,failed,ignored,measured,filtered=map(int,counts)
            image_path=Path(image)
            need('..' not in image_path.parts,'EXAMPLE_IMAGE_PATH')
            image=str(image_path if image_path.is_absolute() else R/image_path)
            lifecycle_name=public_fixture['ignored_test_census']['test_names'][example]
            lifecycle_successes=re.findall(
                r'^test ([A-Za-z0-9_:]+) \.\.\. ok$',body,re.MULTILINE)
            need(lifecycle_successes.count(lifecycle_name)==1
                 and sum(name.endswith('::'+SNAPSHOT_LIFECYCLE_TEST)
                         for name in lifecycle_successes)==1,
                 'EXAMPLE_SNAPSHOT_LIFECYCLE_SUCCESS_'+example)
            need(image==selected[role]['image']['path'] and passed>=(24 if example=='concurrent_load' else 55)
                 and (failed,ignored,measured,filtered)==(0,0,0,0),'EXAMPLE_TESTS_'+example)
            result[example]={'passed':passed,'failed':failed,'ignored':ignored,'measured':measured,
                             'filtered':filtered,'executable':image}
        result['public_fixture']=public_fixture
        return result
    if name in ('python-release','python-namespace',*W07_PUBLIC):
        summaries=re.findall(r'^Ran (\d+) tests? in ([0-9]+(?:\.[0-9]+)?)s$',text,re.MULTILINE)
        ending=text
        observations=None
        if name=='w07-accounting':
            head,sep,tail=text.rstrip('\n').rpartition('\n')
            need(bool(sep),'W07_ACCOUNTING_SWAP_RECORD')
            try: observations=json.loads(tail)
            except json.JSONDecodeError: raise ValueError('W07_ACCOUNTING_SWAP_RECORD') from None
            need(type(observations) is dict and set(observations)=={'schema','observations'}
                 and observations['schema']=='public-w07-owned-process-swap-v1'
                 and type(observations['observations']) is list and observations['observations']
                 and all(type(row) is dict and set(row)=={'phase','address_spaces_observed','swap_kib'}
                         and row['phase'] in ('before','before_cleanup','after')
                         and type(row['address_spaces_observed']) is int
                         and type(row['swap_kib']) is list
                         and row['address_spaces_observed']==len(row['swap_kib'])
                         and all(type(value) is int and value==0 for value in row['swap_kib'])
                         for row in observations['observations'])
                 and {'before','after'}<=set(row['phase'] for row in observations['observations']),
                 'W07_ACCOUNTING_SWAP_RECORD')
            ending=head+'\n'
        terminal=re.search(r'(?m)^-{5,}\nRan (\d+) tests? in ([0-9]+(?:\.[0-9]+)?)s\n\nOK\n?\Z',ending)
        need(len(summaries)==1 and terminal is not None and summaries[0]==terminal.groups()
             and int(terminal.group(1))>0,'PYTHON_PUBLIC_TESTS_'+name)
        count=int(terminal.group(1))
        result={'tests_run':count,'passed':count,'failed':0,'errors':0,'skipped':0,
                'summary':'OK','test_seconds':float(terminal.group(2))}
        if observations is not None:result['swap_observations']=observations['observations']
        return result
    return {}


def validate_stage_receipt(route,name,ref_row,snapshot,runner):
    need(ref_row=={'path':str(Path(route['stage_evidence_root'])/(name+'.json')),
                   'sha256':ref_row.get('sha256')},'STAGE_REF_PATH')
    record=read_ref(ref_row)
    need(record.get('state')=='TERMINAL' and record.get('exit_code')==0
         and record.get('timed_out') is False and record.get('cwd')==str(R)
         and record.get('command')==receipt_argv(name) and record.get('timeout_seconds')==TIMEOUT[name]+60,
         'STAGE_TERMINAL_COMMAND_'+name)
    log=Path(ref_row['path']).with_suffix('.log')
    need(file_hash(log)==record.get('log_sha256'),'STAGE_LOG_HASH')
    raw=log.read_bytes();need(len(raw)<=64*1024**2,'STAGE_LOG_BOUND')
    lines=raw.decode().splitlines(keepends=True);markers=[]
    for i,line in enumerate(lines):
        if line.startswith('{'):
            row=json.loads(line)
            if row.get('schema') in ('cec-zero-swap-command-v1','cec-w07-w08-direct-stage-v1'):
                markers.append((i,row))
    need(len(markers)==4 and [row['schema'] for _,row in markers]==
         ['cec-zero-swap-command-v1','cec-w07-w08-direct-stage-v1',
          'cec-w07-w08-direct-stage-v1','cec-zero-swap-command-v1'],'STAGE_MARKER_ORDER')
    (a,g0),(b,s0),(c,s1),(d,g1)=markers
    need(g0.get('stage')=='before' and g1.get('stage')=='after' and g1.get('exit_code')==0
         and g0.get('cpus')==list(range(4)) and g0.get('memory_max_bytes')==16*1024**3,
         'STAGE_GUARDS')
    for guard_row in (g0,g1):
        need(all(guard_row.get('swap',{}).get(k)==0 for k in ('max_bytes','current_bytes','peak_bytes')),'STAGE_SWAP')
    for stage_row,phase in ((s0,'before'),(s1,'after')):
        need(stage_row.get('phase')==phase and stage_row.get('stage')==name
             and stage_row.get('source')==snapshot and stage_row.get('runner')==runner,
             'STAGE_SOURCE_'+name)
        stage_guard=stage_row.get('guard')
        need(type(stage_guard) is dict and stage_guard.get('cpus')==list(range(4))
             and stage_guard.get('memory_max_bytes')==16*1024**3
             and stage_guard.get('swap_bytes')==0,'STAGE_RESOURCE_GUARD_'+name)
        validate_process_tree_observation(stage_guard.get('process_tree_swap'))
    public_fixture=s0.get('public_fixture')
    need(public_fixture==s1.get('public_fixture'),'PUBLIC_FIXTURE_BEFORE_AFTER')
    if name=='examples-public':
        current_fixture=validate_public_snapshot_fixture(route,public_fixture)
        fixture_path=public_fixture['fixture']['path']
    else:
        need(public_fixture is None,'PUBLIC_FIXTURE_STAGE_SCOPE')
        fixture_path=None
    need(s0.get('tools')==s1.get('tools')
         and s0.get('command')==cargo_argv(route,name,fixture_path)
         and s1.get('exit_code')==0,'STAGE_CARGO_COMMAND_'+name)
    cargo=''.join(lines[b+1:c]);need(s1.get('cargo_output_sha256')==sha(cargo.encode()),'CARGO_PAYLOAD_HASH')
    selected=select_rows(cargo,name,route)
    need(s1.get('selected')==selected,'SELECTED_CARGO_ROWS')
    return {'tools':s0['tools'],'selected':selected,
            'public':public_results(name,cargo,selected,public_fixture),
            'closure':closed_unit(g0['unit'],name),'fresh':{k:v['compiler_artifact']['fresh'] for k,v in selected.items()}}


def copy_new(source,destination,mode):
    source=Path(source);destination=Path(destination)
    before=source.stat();need(stat.S_ISREG(before.st_mode) and not source.is_symlink(),'COPY_SOURCE')
    stable=lambda item:(item.st_dev,item.st_ino,item.st_mode,item.st_nlink,item.st_uid,
                        item.st_gid,item.st_size,item.st_mtime_ns,item.st_ctime_ns)
    expected=file_hash(source)
    fd=os.open(destination,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,'wb') as out,source.open('rb') as inp:
        shutil.copyfileobj(inp,out,1024**2);out.flush();os.fsync(out.fileno())
    destination.chmod(mode)
    need(stable(source.stat())==stable(before) and file_hash(source)==expected and file_hash(destination)==expected
         and destination.stat().st_nlink==1 and stat.S_IMODE(destination.stat().st_mode)==mode,'COPY_READBACK')
    return ref(destination)


def artifact_store(*, create=True):
    """Execute only the source-pinned helper bytes held by this reader."""
    path = R / 'scripts/cec_artifacts.py'
    need(path.is_absolute() and path.resolve(strict=True) == path, 'ARTIFACT_HELPER_SOURCE_PATH')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
             and not before.st_mode & 0o022 and 0 < before.st_size <= 1024**2,
             'ARTIFACT_HELPER_SOURCE_METADATA')
        raw = stream.read(1024**2 + 1)
        version = lambda info: (info.st_dev, info.st_ino, info.st_mode, info.st_uid,
            info.st_gid, info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        need(len(raw) == before.st_size and version(before) == version(os.fstat(stream.fileno()))
             == version(path.stat(follow_symlinks=False)), 'ARTIFACT_HELPER_SOURCE_CHANGED')
    need(sha(raw) == ARTIFACT_HELPER_SHA256, 'ARTIFACT_HELPER_SOURCE_HASH')
    module = types.ModuleType('cec_native_artifacts')
    module.__file__ = str(path)
    sys.modules[module.__name__] = module
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module.Store(create=create)

def share_image(source, destination, expected, size=None):
    store = artifact_store()
    pin = store.import_file(Path(source), expected=expected)
    store.materialize(pin, Path(destination), size=size)
    row = ref(destination)
    need(row['sha256'] == expected and (size is None or row['bytes'] == size), 'SHARED_IMAGE_CONTENT')
    verify_shared_image(row, store)
    return row


def verify_shared_image(row, store=None):
    store = artifact_store(create=False) if store is None else store
    image = Path(row['path'])
    obj = store.verify(row['sha256'], size=row['bytes'])
    info = image.stat(follow_symlinks=False)
    need(image.resolve(strict=True) == image and stat.S_ISREG(info.st_mode)
         and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o500
         and os.path.samestat(info, obj.stat(follow_symlinks=False)), 'SHARED_IMAGE_BINDING')


def write_new(path,value):
    path=Path(path);fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400)
    with os.fdopen(fd,'wb') as out:out.write(encoded(value));out.flush();os.fsync(out.fileno())
    path.chmod(0o400);return {k:ref(path)[k] for k in ('path','sha256')}


def private_parent(path):
    path=Path(path);st=path.stat()
    need(path.resolve(strict=True)==path and stat.S_ISDIR(st.st_mode)
         and st.st_uid==os.getuid() and stat.S_IMODE(st.st_mode)==0o700,'PRIVATE_CANONICAL_OUTPUT_PARENT')
    return (st.st_dev,st.st_ino,st.st_uid,st.st_mode)


def documents(route,stage_refs,stages,images,archive,oparchive,disposition,origin,producer,variant):
    need(variant in ('W07','W08'),'BUNDLE_VARIANT')
    source=route['operational_source_sha256'];profile={n:source[n] for n in PROFILE}
    created=datetime.datetime.now(datetime.timezone.utc).isoformat()
    evidence={v['path']:v['sha256'] for v in stage_refs.values()}
    guard=route['guard_candidate'];release=stage_refs['release'];node_stage=stage_refs['node-no-run']
    selected_node=stages['release']['selected']['production_node'] if variant=='W07' else stages['node-no-run']['selected']['node']
    python_stages=(*W07_PUBLIC,'python-namespace') if variant=='W07' else ('python-release','python-namespace')
    native={'.local/bin/cometbft-v0.38.26-cec-p0-deps':images['engine']['sha256'],
            '.local/bin/cec-engine-observer':images['helper']['sha256'],
            '.local/engine-guard-builds/storage-candidate-01/bin/cec-engine-guard':images['engine_guard']['sha256'],
            '../cec-support/evidence/p6-native-storage/candidate-01/candidate-lock.json':guard['sha256'],
            'artifacts/abci-engine-lock.json':source['artifacts/abci-engine-lock.json']}
    runtime={'schema':'cec-ironwood-smoke-build-freeze-v1','created_utc':created,
             'source_commit':route['source_commit'],'source_files':source,'source_archive':archive['path'],
             'source_archive_sha256':archive['sha256'],'compiled_source_archive':archive,
             'operational_source_archive':oparchive,'operational_source_disposition':disposition,
             'public_files':profile,'native_input_sha256':native,
             'binary_files':{LEAVES[k]:{'source':(selected_node if k=='node' else stages['release']['selected'][k])['image']['path'],
                 'retained':images[k]['path'],'sha256':images[k]['sha256'],'bytes':images[k]['bytes']}
                 for k in ('generator','node','wallet')},
             'driver_sha256':images['driver']['sha256'],'release_record':release['path'],
             'release_record_sha256':release['sha256'],'freeze_tool_sha256':producer['sha256'],
             'qualification':origin,'cargo_artifacts':origin,
             'scope':variant+' candidate public build only; independent review/adoption and native NOT_RUN.'}
    network={'schema':'cec-concurrent-network-freeze-v2','state':'CANDIDATE_LOCAL_BUILD_INDEPENDENT_REVIEW_REQUIRED',
             'binaries':{k:{f:images[k][f] for f in ('path','sha256')}
                for k in ('generator','node','wallet','engine','helper','engine_guard','driver')},
             'profile':profile,'source_sha256':source,'build_evidence_sha256':evidence,
             'guard_candidate_sha256':guard['sha256']}
    def driver(kind,example):
        return {'schema':'cec-concurrent-load-build-review-v2' if kind=='concurrent' else 'cec-sequential-load-build-review-v1',
             'recorded_utc':created,'state':'COMPONENT_PASS_NATIVE_NOT_RUN','git_head':route['source_commit'],
             'source_review_sha256':route['source_review']['sha256'],'source_sha256':source,
             'binaries':{'driver':images[kind+'_driver'],'test_harness':images[kind+'_tests']},
             'profile':profile,'compiler':{'tools':stages['release']['tools'],'origin_binding':origin,
                 'operational_document_revision':disposition},'cargo':{'locked':True,'offline':True},
             'feature_scope':'Default features only; exact '+('W07 opt3 production node' if variant=='W07' else 'W08 opt3 node lib-test image')+' and ordinary example harnesses',
             'build_resources':{'cpus':list(range(4)),'memory_max_bytes':16*1024**3,'memory_swap_max':0,
                 'cargo_build_jobs':4,'rayon_threads':2,'per_heavy_command_timeout_seconds':1800},
             'runtime_resource_review':{'status':'NATIVE_NOT_RUN'},
             'results':{'fmt':'PASS','check':'PASS','clippy':'PASS','release_link':'PASS',
                 'pure_tests':{k:v for k,v in stages['examples-public']['public'][example].items() if k!='executable'},
                 'python_tests':{n:stages[n]['public'] for n in python_stages}},
             'evidence':{'qualification':origin,'origin_binding':origin},'owned_processes':[],
             'private_scratch_remaining':[],'supersedes_for_native_use':[],
             'fix_scope':variant+' public image graph; independent review/root adoption pending',
             'original_source_copy_verified':True,'required_evidence_sha256':evidence}
    node={'schema':'cec-w08-node-test-build-v1','state':'CANDIDATE_LOCAL_BUILD_INDEPENDENT_REVIEW_REQUIRED',
          'source_commit':route['source_commit'],'source_sha256':source,'profile':profile,
          'binary':images['node'],'test_entry':'w08_gate::native_entry',
          'runtime_context_schema':'cec-w08-test-runtime-context-v1',
          'gate_context_schema':'cec-w08-node-gate-context-v1',
          'contract_sha256':sha(encoded({path:source[path] for path in sorted(REQUIRED_W08_PATHS)})),
          'cargo_artifact':stages['node-no-run']['selected']['node']['compiler_artifact'],
          'original_image':stages['node-no-run']['selected']['node']['image'],
          'cargo_record':node_stage,'build_evidence_sha256':evidence}
    docs={'runtime-build-freeze.candidate.json':runtime,'network-build-freeze.candidate.json':network,
            'concurrent-driver-freeze.candidate.json':driver('concurrent','concurrent_load'),
            'sequential-driver-freeze.candidate.json':driver('sequential','end_to_end')}
    if variant=='W08':docs['w08-node-build.candidate.json']=node
    return docs


def bundle_sources(images_source,variant):
    """Select one authenticated node origin and every other network/driver role."""
    need(variant in ('W07','W08') and set(images_source)==set(LEAVES)|{'production_node'},
         'COMPLETE_EIGHT_RUST_ORIGINS')
    node_role='production_node' if variant=='W07' else 'node'
    need(images_source['production_node']['image']['path']!=images_source['node']['image']['path'],
         'DISTINCT_NODE_CARGO_ORIGINS')
    selected={role:images_source[role] for role in LEAVES if role!='node'}
    selected['node']=images_source[node_role]
    need(set(selected)==set(LEAVES),'COMPLETE_BUNDLE_ROLES')
    return selected


def write_bundle(route,variant,art,out,images_source,qualification,qualification_sha256,
                 qpath,stages,tools,producer):
    need(variant in ('W07','W08'),'BUNDLE_VARIANT')
    art.mkdir(mode=0o700);out.mkdir(mode=0o700)
    (art/'bin').mkdir(mode=0o700);(art/'profile').mkdir(mode=0o700)
    archive=copy_new(route['source_archive']['path'],art/'source.tar',0o400)
    oparchive=copy_new(route['operational_archive']['path'],art/'operational-source.tar',0o400)
    sources=bundle_sources(images_source,variant)
    images={role:share_image(row['image']['path'],art/'bin'/LEAVES[role],row['image']['sha256'],row['image']['bytes'])
            for role,row in sources.items()}
    need(set(images)==set(LEAVES), 'COMPLETE_RETAINED_IMAGE_ROLES')
    for name in PROFILE:copy_new(R/name,art/'profile'/Path(name).name,0o400)
    disposition=write_new(out/'SOURCE-DISPOSITION.json',
        {'schema':'cec-w08-source-disposition-v1','source_commit':route['source_commit'],
         'source_tree':route['source_tree'],'count':route['source_count'],'compiled_archive':archive,
         'operational_archive':oparchive,'committed_source_sha256':route['source_sha256'],
         'operational_source_sha256':route['operational_source_sha256'],
         'changed_paths':route['overlay_paths'],'source_identity':route['source_identity'],
         'production_sources_changed_by_overlay':False})
    python_stages=(*W07_PUBLIC,'python-namespace') if variant=='W07' else ('python-release','python-namespace')
    origin=write_new(out/'ORIGIN-BINDING.json',
        {'schema':('cec-w07-w08-origin-binding-v2' if route['schema']==ROUTE_V2 else 'cec-w07-w08-origin-binding-v1'),
         **({'source_view':route['source_view']} if route['schema']==ROUTE_V2 else {}),'state':STATE,'bundle':variant,
         'source_commit':route['source_commit'],'source_tree':route['source_tree'],
         'qualification':{'path':str(qpath),'sha256':qualification_sha256},
         'source_identity':route['source_identity'],'stage_records':qualification['stage_records'],
         'selected_cargo_artifacts':images_source,'bundle_image_origins':sources,
         'closed_units':[row['closure'] for row in stages.values()],'compiled_archive':archive,
         'operational_document_disposition':disposition,'external_images_only':
             {'manifest':route['external_manifest'],'images':route['external_images'],'new_external_build':False},
         'compiler':tools,'actual_cargo_fresh_flags':{name:row['fresh'] for name,row in stages.items()},
         'node_public':stages['node-public']['public'],'example_public':stages['examples-public']['public'],
         'python_public':{n:stages[n]['public'] for n in python_stages},'native':'NOT_RUN'})
    desc={name:write_new(out/name,value) for name,value in
          documents(route,qualification['stage_records'],stages,images,archive,oparchive,
                    disposition,origin,producer,variant).items()}
    for folder in (art/'bin',art/'profile',art):folder.chmod(0o500)
    manifest={'schema':('cec-w07-w08-build-freeze-candidate-v2' if route['schema']==ROUTE_V2 else 'cec-w07-w08-build-freeze-candidate-v1'),
              **({'source_view':route['source_view']} if route['schema']==ROUTE_V2 else {}),'state':STATE,'bundle':variant,
              'route':{'path':str(ROUTE),'sha256':ROUTE_SHA256},'source_commit':route['source_commit'],
              'source_tree':route['source_tree'],'source_count':route['source_count'],
              'source_map_sha256':route['source_map_sha256'],
              'source_identity':route['source_identity'],'producer':producer,
              'qualification':{'path':str(qpath),'sha256':qualification_sha256},
              'source_disposition':disposition,'origin_binding':origin,'descriptors':desc,
              'retained_images':images,'actual_test_results':{'node':stages['node-public']['public'],
                  'examples':stages['examples-public']['public'],
                  'python':{n:stages[n]['public'] for n in python_stages}},
              'native':'NOT_RUN','adoption':'NOT_RUN'}
    return {'path':str(out/'CANDIDATE-MANIFEST.json'),'state':STATE,'bundle':variant,
            'images':images,'manifest':manifest}


def stage_commands(route):
    root=Path(route['stage_evidence_root'])
    return {name:['/usr/bin/python3','-B',str(R/'scripts/evidence.py'),'--label',
        str((root/name).relative_to(S)),'--timeout',str(TIMEOUT[name]+60),
        '--',*receipt_argv(name)] for name in STAGES}


def command_manifest(route,snapshot,producer,emitter):
    return {'schema':COMMANDS_V2,'route':{'path':str(ROUTE),'sha256':ROUTE_SHA256},
            'producer':producer,'emitter':emitter,'source':snapshot,'source_view':route['source_view'],
            'stage_order':list(STAGES),'commands':stage_commands(route),
            'operations':{'qualify':operation_argv('qualify')}}


def validate_command_manifest(route,snapshot,producer):
    path=EVIDENCE/'STAGE-COMMANDS.json'
    row={key:ref(path)[key] for key in ('path','sha256')}
    value=read_ref(row)
    emitter=ref(HERE/'run_stages.py')
    need(emitter['sha256']==route['source_sha256'].get('scripts/qualification/native-validation/run_stages.py'),
         'FORMAL_STAGE_EMITTER_PIN')
    need(value==command_manifest(route,snapshot,producer,emitter),'FORMAL_STAGE_COMMAND_MANIFEST')
    return row


def qualification_value(route,refs,snapshot,producer):
    value={'schema':'cec-w07-w08-direct-qualification-v1','route_sha256':ROUTE_SHA256,
           'source_commit':route['source_commit'],'stage_records':refs}
    if route['schema']==ROUTE_V2:
        value.update(schema=QUALIFICATION_V2,source_view=route['source_view'],
                     source=snapshot,producer=producer,
                     command_manifest=validate_command_manifest(route,snapshot,producer))
    return value


def validate_qualification(route,value,snapshot,producer):
    need(type(value) is dict and type(value.get('stage_records')) is dict
         and set(value['stage_records'])==set(STAGES),'QUALIFICATION_FIELDS')
    expected=qualification_value(route,value['stage_records'],snapshot,producer)
    need(value==expected,'QUALIFICATION_FIELDS')
    return value


def freeze(route,qualification,qualification_sha256):
    need(Path.cwd()==R and digest(qualification_sha256),'FREEZE_CWD_PIN')
    guard(route);snapshot=source_check(route);runner=ref(Path(__file__))
    qpath=Path(qualification);need(qpath==Path(route['stage_evidence_root'])/'QUALIFICATION.json','QUALIFICATION_PATH')
    qualification=read_ref({'path':str(qpath),'sha256':qualification_sha256})
    validate_qualification(route,qualification,snapshot,runner)
    stages={name:validate_stage_receipt(route,name,qualification['stage_records'][name],snapshot,runner)
            for name in STAGES}
    need(len({row['closure']['unit'] for row in stages.values()})==len(STAGES),'DISTINCT_STAGE_UNITS')
    tools=stages['format']['tools'];need(all(row['tools']==tools for row in stages.values()),'CROSS_STAGE_TOOLCHAIN')
    need(stages['node-public']['public']['passed']>0,'NODE_PUBLIC_REQUIRED')
    images_source={role:item for row in stages.values() for role,item in row['selected'].items()}
    for role,row in route['external_images'].items():
        need(ref(row['path'])==row and Path(row['path']).stat().st_mode&0o111,'EXTERNAL_IMAGE_CHANGED')
        images_source[role]={'image':row}
    historical=read_ref(route['external_manifest'])
    need({name:historical['retained_images'][name] for name in route['external_images']}==route['external_images'],
         'EXTERNAL_MANIFEST_JOIN')
    for role,leaf in [('driver','scripts/cec-lab'),('scenario','scripts/cec-scenarios.py'),
                      ('artifact_helper','scripts/cec_artifacts.py')]:
        images_source[role]={'image':ref(R/leaf)}
        need(images_source[role]['image']['sha256']==route['source_sha256'][leaf],'SCRIPT_SOURCE')
    need(set(images_source)==set(LEAVES)|{'production_node'},'IMAGE_ROLES')
    for row in images_source.values():need(ref(row['image']['path'])==row['image'],'ORIGINAL_IMAGE_CHANGED')
    read_ref(route['guard_candidate']);read_ref(route['source_review'])
    roots=((Path(route['artifact_root']),Path(route['candidate_root'])),
           (Path(route['artifact_root_w07']),Path(route['candidate_root_w07'])))
    need(len({path for pair in roots for path in pair})==4 and
         all(not path.exists() and not path.is_symlink() for pair in roots for path in pair),
         'CREATE_ONLY_DESTINATIONS')
    parents={parent:private_parent(parent) for pair in roots for path in pair for parent in (path.parent,)}
    producer=ref(Path(__file__))
    w08=write_bundle(route,'W08',*roots[0],images_source,qualification,
                     qualification_sha256,qpath,stages,tools,producer)
    w07=write_bundle(route,'W07',*roots[1],images_source,qualification,
                     qualification_sha256,qpath,stages,tools,producer)
    retained=[row for result in (w08,w07) for row in result['images'].values()]
    store=artifact_store()
    for row in retained: verify_shared_image(row, store)
    need(source_check(route)==snapshot and guard(route),'FREEZE_SOURCE_DRIFT')
    need(all(private_parent(parent)==identity for parent,identity in parents.items()),'OUTPUT_PARENT_DRIFT')
    for result in (w08,w07):
        write_new(result['path'],result.pop('manifest'))
        del result['images']
    print(json.dumps({'candidates':[w08,w07],'state':STATE}),flush=True)


def qualify(route):
    need(Path.cwd()==R,'QUALIFICATION_CWD')
    guard(route);snapshot=source_check(route);runner=ref(Path(__file__))
    root=Path(route['stage_evidence_root']);need(root.is_dir() and root.resolve(strict=True)==root,'STAGE_EVIDENCE_ROOT')
    private_parent(root)
    destination=root/'QUALIFICATION.json';need(not destination.exists() and not destination.is_symlink(),'QUALIFICATION_CREATE_ONLY')
    refs={name:{'path':str(root/(name+'.json')),'sha256':file_hash(root/(name+'.json'))} for name in STAGES}
    stages={name:validate_stage_receipt(route,name,refs[name],snapshot,runner) for name in STAGES}
    need(len({row['closure']['unit'] for row in stages.values()})==len(STAGES),'DISTINCT_STAGE_UNITS')
    need(all(row['tools']==stages['format']['tools'] for row in stages.values()),'CROSS_STAGE_TOOLCHAIN')
    need(source_check(route)==snapshot and guard(route),'QUALIFICATION_DRIFT')
    value=qualification_value(route,refs,snapshot,runner)
    result=write_new(destination,value)
    print(json.dumps({'qualification':result,'state':'PUBLIC_BUILD_RECORDS_QUALIFIED_FREEZE_NOT_RUN'}),flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    add_common_arguments(parser)
    sub=parser.add_subparsers(dest='action',required=True)
    stage_parser=sub.add_parser('stage');stage_parser.add_argument('name',choices=STAGES)
    sub.add_parser('qualify')
    freeze_parser=sub.add_parser('freeze');freeze_parser.add_argument('--qualification',type=Path,required=True)
    freeze_parser.add_argument('--qualification-sha256',required=True)
    args=parser.parse_args()
    configure_arguments(args)
    route=load_route()
    if args.action=='stage':stage(route,args.name)
    elif args.action=='qualify':qualify(route)
    else:freeze(route,args.qualification,args.qualification_sha256)


if __name__=='__main__': main()
