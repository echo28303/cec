#!/usr/bin/env python3
"""Exact S23 gated Tor DATA admission; never starts a service or reads a wallet.

The owner freezes this prospective selection and passes its digest explicitly.
This module grants neither provider operations nor financial continuation.
"""
import hashlib
import json
import os
import re
from pathlib import Path
import stat

import cec_tor as tor

WORKSPACE = Path('/media/echo/WD4TB1/privacy_coin/cec')
BASE = WORKSPACE / '.local/CEC-PNDR/S23'
ORIGINAL = BASE / 'attempt-01/rescue-01'
DISPOSABLE = BASE / 'attempt-01/c23g01'
OBSERVER_SELECTION = BASE / 'gated-completion-01/tor-observer-selection.json'
QUALIFICATION_SELECTION = DISPOSABLE / 'tor-selection.json'
REPAIR = WORKSPACE.parent / 'cec-support/programs/CEC-PNDR/conformance/s23/rescue-tor-repair-01.json'
TOR_SHA256 = 'bbf2cf4171afaf4d5732d767cda142cc1437f65e85bdeb86bc1ee99d655e3b1a'
SOURCES = ('scripts/cec_tor.py', 'scripts/cec_tor_service.py', 'scripts/cec_s23_gated_tor.py')
# Reviewed launcher tool sources; unchanged bindings from tor-launcher-closure-01.
TOOL_SHA256 = {
    'chutney/lib/chutney/Host.py':
        'dbd86857b270e2a6024a6420dc7fb82fd30bc2de48adebfce1657a86c2b4fc2c',
    'chutney/lib/chutney/TorNet.py':
        '9eedf95936bb6d40ea6924f956238d740f716ac384b5c8fee3aa05f99ffd64ce',
    'chutney/lib/chutney/Traffic.py':
        '2f5ddf5914f9037298d8b73096667224a5cf61015d2778a417e8c536b49e4de3',
    'chutney/lib/chutney/Util.py':
        '2b5e5a8c4ce58bfadd498b2418190a75a595e431f529f067135e6d00ecd06b4c',
    'chutney/lib/chutney/__init__.py':
        'f781d9a0696678e330e2dd92a9f96a4082be0573a0cb7d5b1f5477af6d5b82b5',
    'chutney/lib/chutney/arti/__init__.py':
        'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    'chutney/lib/chutney/arti/builder.py':
        '90aff1f10f76151512a14888ee129cd0c845b2f2f8e8f01eaf2f1546ce0c2e09',
    'chutney/lib/chutney/arti/config.py':
        '633673efd8ea9f240414bcbb9f9f52417ada80f5c155506f502334860a7710e7',
    'chutney/lib/chutney/arti/controller.py':
        '3eb672ee1239c4a3272cf8ae9ba0369e07339cba9fa74ae088c26192fca4c146',
    'chutney/lib/chutney/chutney_logging.py':
        'afa5f353cfb3230280b7f8a16fdb37d57889eb48cba00f4fd4d51cc92031dcde',
    'chutney/lib/chutney/dirinfo.py':
        '412d68cd6b30bda80f09271d46c54dda735ed8b6a563bf4bd707d3d83b29bbc4',
    'chutney/lib/chutney/envvars.py':
        'c5962ea3cf298901218898e9fffff01c30e89416c3f417090aa10689901e34e9',
    'chutney/lib/chutney/errors.py':
        'd5e03385389608736d729eb646f8a071b4d6159db9bf215864a3535d0e1d77a9',
    'chutney/lib/chutney/jsonable.py':
        'f20bea21af064fbd2c88bbb1ddd5267ca4dc6579f539cb4f0a607ddd353634f4',
    'chutney/lib/chutney/known_bins.py':
        '16d27b79321cb93cbc3604e854daa6fceb7eb7527d63bf2771f5aa452fd39f4d',
    'chutney/lib/chutney/launcher.py':
        'ac246da7606c268e2dabb9b7002640422d15686c2602b68ab3fcacd892275445',
    'chutney/lib/chutney/main.py':
        '4b6a5d950a6a04739490af7205e9537917cc718bd3d5dcc6a487013bd6e5fe56',
    'chutney/lib/chutney/network_tests/__init__.py':
        '1425ef6771a3555fd9d398288996e32d03860c6d8cd2b2c76d0e6187c7f7f198',
    'chutney/lib/chutney/network_tests/verify.py':
        'bfdcd722ca389e8a442625964be518eef501d9f245fd7c6b0bdf9e4f52541a4a',
    'chutney/lib/chutney/node_builder.py':
        '929a9d19a6bf85c4e0ed92d93e40d021b78551c85894cabe88568a90c9fa8d25',
    'chutney/lib/chutney/node_controller.py':
        '714f6ac8fd6d86a2b727ac592354b480b3a8c7b16585fbc25abeafa2dd75f9d9',
    'chutney/lib/chutney/shadow.py':
        '205729334cc2224430908cab820e9196a246ce397b703462acfb4594d845fc55',
    'chutney/lib/chutney/tor/__init__.py':
        'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    'chutney/lib/chutney/tor/builder.py':
        'd6fb3dd45afe053365ad4b8d8423c67d86e73e7fc4cc9fa43111350111da959b',
    'chutney/lib/chutney/tor/controller.py':
        'd475eb0233ed41a652770baaf2c0223316b8ea7b645a83f1417ed8e6ed9a8874',
    'chutney/lib/chutney/tor/torrc.py':
        'f8da494e5a9663f5f7aba83680a8fd8bdb899adaa83e7f80766a59ad845b1b89',
    'chutney/lib/chutney/tor/util.py':
        '9b0c380571f84cfcf7f98572c2d39541efa32575a422f3c23b17289e852cc0db',
    'chutney/lib/chutney/util/ipaddress.py':
        'fff490a1531a72a657a18d48b92d7178082628195589e958347482de4000ee1f',
    'chutney/lib/chutney/util/shadow.py':
        '74a1d0b938fcef65e655a1ab9f4aa5f35364c3ba6cbd9b9cc3b85b7bbaa853f3',
    'chutney/lib/chutney/data/networks/hs-v3-min':
        'd7214724b2c777c54fb0808945e250bad020b2e9cd2349a2da516c9a5f9fa901',
}
TOOL_ALIASES = {'chutney/networks/hs-v3-min': 'chutney/lib/chutney/data/networks/hs-v3-min'}
PROFILES = {
    'observer': {'selection': OBSERVER_SELECTION, 'root': ORIGINAL,
                 'state': BASE / 'attempt-01/tor',
                 'backends_file': ORIGINAL / 'control/service-backends.json',
                 'runtime_config': ORIGINAL / 'control/runtime-rescue-renewed-05.json',
                 'runtime_selection': ORIGINAL / 'control/native-runtime-rescue-renewed-05.json',
                 'control_name': 'gated-observe-01', 'mapping_generation': 9,
                 'service_mapping_generation': 8, 'full_starts': 1},
    'qualification': {'selection': QUALIFICATION_SELECTION, 'root': DISPOSABLE,
                      'state': DISPOSABLE / 't', 'backends_file': DISPOSABLE / 'mapping.json',
                      'runtime_config': DISPOSABLE / 'runtime.json',
                      'runtime_selection': DISPOSABLE / 'origin.json',
                      'control_name': 'gated-qualify-01', 'mapping_generation': 1,
                      'service_mapping_generation': 1, 'full_starts': 2},
}


FINANCIAL = {'completion19': ('completion', 19, 21600, 22860, 22900),
             'receive20': ('receive-accounting', 20, 7200, 8460, 8500),
             'cold21': ('cold', 21, 10800, 12060, 12100)}
AUTHORITY = ORIGINAL / 'control/gated-completion-authority.json'
CONTROLLER = WORKSPACE.parent / 'cec-support/programs/CEC-PNDR/conformance/s23/gated_complete.py'
AUTHORITY_SELECTOR = CONTROLLER.with_name('gated_completion_authority.py')
READ_SESSIONS = BASE / 'startup-recovery-01'
RECOVERY_SESSIONS = BASE / 'storage-recovery-01'
for name, (phase, index, work, protected, capture) in FINANCIAL.items():
    PROFILES[name] = {
        **PROFILES['observer'],
        'selection': BASE / f'gated-completion-01/tor-{name}-selection.json',
        'runtime_config': ORIGINAL / 'control/runtime-gated-completion-01.json',
        'runtime_selection': ORIGINAL / 'control/native-runtime-gated-completion-01.json',
        'control_name': {'completion19': 'gated-complete-19', 'receive20': 'gated-receive-20',
                         'cold21': 'gated-cold-21'}[name],
        'authority_phase': phase, 'debit_index': index, 'workload_seconds': work,
        'seconds': protected, 'outer_capture_seconds': capture, 'ports': list(range(81, 87)),
    }


def read_session_profile(path):
    """Exact successor READ paths; the consumed historical session stays fixed."""
    path = Path(path)
    match = re.fullmatch(r'read-session-([0-9]{2,})', path.parent.name)
    tor.require(path.name == 'tor-selection.json' and path.parent.parent == READ_SESSIONS
                and match is not None and int(match[1]) >= 2
                and match[1] == f'{int(match[1]):02}'
                and len('gated-observe-' + match[1]) <= 32, 'TOR_GATED_READ_SESSION')
    index = int(match[1])
    return {**PROFILES['observer'], 'selection': path, 'session_index': index,
            'control_name': f'gated-observe-{index:02}'}


def recovery_profile(path, stage, session_index=None):
    """One exact recovery attempt, never a general post-financial READ permit."""
    path = Path(path)
    match = re.fullmatch(r'storage-recovery-([0-9]{4,})', path.parent.name)
    tor.require(path.name == 'tor-selection.json' and path.parent.parent == RECOVERY_SESSIONS
                and match is not None and int(match[1]) > 0
                and match[1] == f'{int(match[1]):04}'
                and len('gated-recovery-' + match[1]) <= 32, 'TOR_GATED_RECOVERY_ATTEMPT')
    index = int(match[1])
    names = {row[0]: name for name, row in FINANCIAL.items()}
    tor.require(stage == 'recovery-observation' or stage in names, 'TOR_GATED_RECOVERY_STAGE')
    name = 'observer' if stage == 'recovery-observation' else names[stage]
    # Preserve every consumed attempt through READ11. Terminal7 retention
    # uses runtime06 through receive18 and runtime07 for receive19. Staged
    # receive20/cold21 use runtime08; this selector grants no execution permit.
    generation = ('01' if index <= 3 else '03' if index <= 5 else '04' if index <= 9
                  else '05' if index <= 11 else '06' if index <= 18 else '07' if index == 19 else '08' if index <= 21 else '09')
    profile = {**PROFILES[name], 'selection': path, 'attempt_index': index,
               'attempt_id': f'storage-recovery-{index:04}', 'stage': stage,
               'control_name': f'gated-recovery-{index:04}', 'phase': name,
               'runtime_config': ORIGINAL / f'control/runtime-gated-storage-recovery-{generation}.json',
               'runtime_selection': ORIGINAL / f'control/native-runtime-gated-storage-recovery-{generation}.json'}
    if index >= 22:
        profile['backends_file'] = ORIGINAL / 'control/tor-backends-gated-storage-recovery-09.json'
    if index == 23 and stage == 'cold':
        profile.update(mapping_generation=12,
            runtime_config=ORIGINAL / 'control/runtime-gated-storage-recovery-10.json',
            runtime_selection=ORIGINAL / 'control/native-runtime-gated-storage-recovery-10.json',
            backends_file=ORIGINAL / 'control/tor-backends-gated-storage-recovery-10.json')
    if name == 'observer':
        tor.require(type(session_index) is int and session_index >= 3,
                    'TOR_GATED_RECOVERY_SESSION')
        profile['session_index'] = session_index
    else:
        tor.require(session_index is None, 'TOR_GATED_RECOVERY_SESSION')
    return profile


def active_recovery_authority(authority, record, selector):
    event = selector.active_recovery_attempt(authority)
    read = record['stage'] == 'recovery-observation'
    phase = 'observer' if read else next(name for name, row in FINANCIAL.items()
                                       if row[0] == record['stage'])
    tor.require(authority['schema'] == selector.SCHEMA_V3
                and record['phase'] == phase
                and event['stage'] == record['stage']
                and event['attempt_id'] == record['attempt_id']
                and event['attempt_index'] == record['attempt_index']
                and event['result'] is None and event['result_sha256'] is None,
                'TOR_GATED_RECOVERY_AUTHORITY')
    names = ('runtime_config_sha256', 'runtime_selection_sha256', 'execution_sources_sha256')
    if not read:
        names += ('candidate_sha256',)
    tor.require(all(authority['bindings'][name] == record[name] for name in names)
                and event['admission']['phase_limits_seconds'] == selector.RECOVERY_LIMITS[record['stage']],
                'TOR_GATED_RECOVERY_AUTHORITY')
    if read:
        tor.require(event['read_session_index'] == record['session_index']
                    == authority['provider_observation_sessions_reserved'],
                    'TOR_GATED_RECOVERY_SESSION')
    else:
        tor.require(event['admission']['continuation_index'] == record['debit_index']
                    == authority['retained_continuations']['debited']
                    and event['admission']['actual_continuation_debit']
                    == authority['actual_continuations']['debited'],
                    'TOR_GATED_RECOVERY_AUTHORITY')
    return event


def authority_selector(record, *, inside=False):
    """Load only the independently pinned pure ledger validator/selector."""
    import importlib.util
    tor.require(record.get('authority_selector_file') == str(AUTHORITY_SELECTOR),
                'TOR_GATED_AUTHORITY_SELECTOR')
    path = Path('/gated_completion_authority.py') if inside else AUTHORITY_SELECTOR
    source_bytes(path, record['authority_selector_sha256'])
    spec = importlib.util.spec_from_file_location('cec_s23_authority_selector', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def active_authority(authority, record, selector, phase, *, read=False):
    """Full v2 validation plus exact active event; no event-count assumptions."""
    selector.validate(authority)
    event = (selector.read_event(authority, record['session_index']) if read
             else selector.phase_event(authority, phase))
    tor.require(authority['schema'] == 'cec-pndr-s23-gated-authority-v2'
                and authority['state'] == 'RUNNING' and authority['execution_authorized'] is True
                and authority['phase'] == phase and event == authority['events'][-1]
                and event['result'] is None and event['result_sha256'] is None,
                'TOR_GATED_AUTHORITY')
    bindings = authority['bindings']
    names = ('runtime_config_sha256', 'runtime_selection_sha256', 'execution_sources_sha256')
    if not read:
        names += ('candidate_sha256',)
    tor.require(all(bindings[name] == record[name] for name in names), 'TOR_GATED_AUTHORITY')
    if read:
        tor.require(authority['provider_observation_sessions_reserved'] == record['session_index']
                    and event['admission']['session_index'] == record['session_index']
                    and event['admission']['phase_limits_seconds'] == [1800, 600],
                    'TOR_GATED_READ_SESSION')
    else:
        phase, index, work, protected, capture = FINANCIAL[record['phase']]
        tor.require(authority['retained_continuations']['debited'] == index
                    and event['admission']['continuation_index'] == index
                    and event['admission']['phase_limits_seconds'] == [work, protected, capture],
                    'TOR_GATED_AUTHORITY')
    return event


def financial_authority(authority, record, selector=None):
    """Minimal live reservation binding; the controller validates the full ledger."""
    if authority.get('schema') == 'cec-pndr-s23-gated-authority-v3':
        tor.require(record.get('schema') == 'cec-pndr-s23-gated-tor-selection-v3',
                    'TOR_GATED_RECOVERY_AUTHORITY')
        return active_recovery_authority(authority, record, selector or authority_selector(record))
    if authority.get('schema') == 'cec-pndr-s23-gated-authority-v2':
        tor.require(record.get('schema') == 'cec-pndr-s23-gated-tor-selection-v2',
                    'TOR_GATED_AUTHORITY')
        return active_authority(authority, record, selector or authority_selector(record),
                                FINANCIAL[record['phase']][0])
    phase, index, work, protected, capture = FINANCIAL[record['phase']]
    counter = authority.get('retained_continuations')
    bindings = authority.get('bindings')
    events = authority.get('events')
    tor.require(authority.get('schema') == 'cec-pndr-s23-gated-authority-v1'
                and authority.get('selected_root') == 'C/.local/CEC-PNDR/S23/attempt-01/rescue-01'
                and authority.get('state') == 'RUNNING' and authority.get('execution_authorized') is True
                and authority.get('phase') == phase and type(counter) is dict
                and type(counter.get('maximum')) is int and counter['maximum'] == 21
                and type(counter.get('debited')) is int and counter['debited'] == index
                and authority.get('payment_submissions_authorized') == 0
                and type(authority.get('payment_submissions_authorized')) is int
                and type(authority.get('completion_invocations_maximum')) is int
                and authority['completion_invocations_maximum'] == 1
                and type(bindings) is dict
                and all(bindings.get(name) == record[name] for name in
                        ('runtime_config_sha256', 'runtime_selection_sha256',
                         'candidate_sha256', 'execution_sources_sha256'))
                and type(events) is list and len(events) == index - 16,
                'TOR_GATED_AUTHORITY')
    last = events[-1]
    tor.require(type(last) is dict and last.get('phase') == phase
                and 'result' in last and last['result'] is None
                and 'result_sha256' in last and last['result_sha256'] is None
                and type(last.get('admission')) is dict, 'TOR_GATED_AUTHORITY')
    admission = last['admission']
    encoded = (json.dumps(admission, sort_keys=True, separators=(',', ':')) + '\n').encode()
    tor.require(admission.get('schema') == 'cec-pndr-s23-gated-phase-admission-v1'
                and admission.get('phase') == phase
                and type(admission.get('continuation_index')) is int
                and admission['continuation_index'] == index
                and admission.get('phase_limits_seconds') == [work, protected, capture]
                and all(type(limit) is int for limit in admission['phase_limits_seconds'])
                and admission.get('bindings') == bindings
                and last.get('admission_sha256') == hashlib.sha256(encoded).hexdigest()
                and admission.get('independent_review_resolved') is True
                and admission.get('automatic_retry_authorized') is False
                and type(admission.get('payment_submissions_authorized')) is int
                and admission['payment_submissions_authorized'] == 0,
                'TOR_GATED_AUTHORITY')


def checked_bytes(path, maximum, digest=None, private=True):
    path = Path(path)
    raw = tor.repair_input(path, maximum)
    info = path.lstat()
    tor.require(info.st_nlink == 1 and (not private or info.st_mode & 0o077 == 0),
                'TOR_GATED_INPUT_METADATA')
    tor.require(digest is None or (tor.repair_digest(digest)
                and hashlib.sha256(raw).hexdigest() == digest), 'TOR_GATED_INPUT_PIN')
    return raw


def source_bytes(path, digest):
    """Repo source may be group-writable; bind stable bytes before ro mounting."""
    tor.require(tor.repair_digest(digest) and path.resolve(strict=True) == path,
                'TOR_GATED_SOURCE')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as source:
        before = os.fstat(source.fileno())
        tor.require(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
                    and before.st_nlink == 1 and 0 <= before.st_size <= 2 * 1024 * 1024,
                    'TOR_GATED_SOURCE')
        raw = source.read(2 * 1024 * 1024 + 1)
        identity = lambda info: (info.st_dev, info.st_ino, info.st_size, info.st_mode,
                                 info.st_uid, info.st_nlink, info.st_mtime_ns, info.st_ctime_ns)
        tor.require(len(raw) == before.st_size
                    and identity(before) == identity(os.fstat(source.fileno())) == identity(path.lstat())
                    and hashlib.sha256(raw).hexdigest() == digest, 'TOR_GATED_SOURCE')
    return raw


def admit(path, digest, *, inside=False, prospective_authority=None):
    """Recheck candidate DATA; prospective READ validation cannot launch a service.

    The explicit host-only override validates a pure reservation before debit.
    Service/CLI callers retain the default live-authority check on both sides.
    """
    tor.require(type(inside) is bool, 'TOR_GATED_SCOPE')
    tor.require(prospective_authority is None or
                (inside is False and type(prospective_authority) is dict),
                'TOR_GATED_PROSPECTIVE_HOST_ONLY')
    matches = [(name, row) for name, row in PROFILES.items() if path == row['selection']]
    recovery = isinstance(path, Path) and path.parent.parent == RECOVERY_SESSIONS
    if recovery:
        selected = tor.repair_json(checked_bytes(path, 32768, digest))
        profile = recovery_profile(path, selected.get('stage'), selected.get('session_index'))
        matches = [(profile['phase'], profile)]
    if not matches and isinstance(path, Path) and path.parent.parent == READ_SESSIONS:
        matches = [('observer', read_session_profile(path))]
    if not matches and isinstance(path, Path) and path.name == 'tor-selection.json':
        root = tor.qualification_root(path.parent)
        profile = dict(PROFILES['qualification'])
        profile.update(selection=path, root=root, state=root / 't',
                       backends_file=root / 'mapping.json', runtime_config=root / 'runtime.json',
                       runtime_selection=root / 'origin.json')
        matches = [('qualification', profile)]
    tor.require(len(matches) == 1 and tor.repair_digest(digest), 'TOR_GATED_SCOPE')
    phase, profile = matches[0]
    record = tor.repair_json(checked_bytes(path, 32768, digest))
    successor_read = 'session_index' in profile
    successor = record.get('schema') in ('cec-pndr-s23-gated-tor-selection-v2',
                                        'cec-pndr-s23-gated-tor-selection-v3')
    tor.require((record.get('schema') == 'cec-pndr-s23-gated-tor-selection-v3') == recovery,
                'TOR_GATED_RECOVERY_SCOPE')
    tor.require(not successor_read or successor, 'TOR_GATED_READ_SESSION')
    tor.require(not successor or successor_read or phase in FINANCIAL, 'TOR_GATED_SCOPE')
    tor.require(prospective_authority is None or successor_read,
                'TOR_GATED_PROSPECTIVE_READ_ONLY')
    fixed = {'schema': 'cec-pndr-s23-gated-tor-selection-v3' if recovery else
             'cec-pndr-s23-gated-tor-selection-v2' if successor else
             'cec-pndr-s23-gated-tor-selection-v1', 'phase': phase,
             **{name: str(profile[name]) for name in
                ('root', 'state', 'backends_file', 'runtime_config', 'runtime_selection')},
             **{name: profile[name] for name in
                ('control_name', 'mapping_generation', 'service_mapping_generation', 'full_starts')},
             'config_generation': 3, 'seconds': profile.get('seconds', 1800),
             'ports': profile.get('ports', [81, 83]),
             'refresh_restarts_per_start': 1, 'tor_repair_pin': str(REPAIR),
             'repaired_tor_sha256': TOR_SHA256}
    digest_fields = ('backends_sha256', 'runtime_config_sha256', 'runtime_selection_sha256',
                     'tor_repair_pin_sha256')
    if successor:
        fixed.update(authority_file=str(AUTHORITY), authority_selector_file=str(AUTHORITY_SELECTOR))
        digest_fields += ('authority_selector_sha256',)
    if successor_read:
        fixed['session_index'] = profile['session_index']
        digest_fields += ('execution_sources_sha256',)
    if recovery:
        fixed.update({name: profile[name] for name in ('attempt_id', 'attempt_index', 'stage')})
    if phase in FINANCIAL:
        fixed.update(authority_file=str(AUTHORITY), controller_file=str(CONTROLLER),
                     debit_index=profile['debit_index'], workload_seconds=profile['workload_seconds'],
                     outer_capture_seconds=profile['outer_capture_seconds'])
        digest_fields += ('authority_sha256', 'controller_sha256',
                          'candidate_sha256', 'execution_sources_sha256')
    tor.require(set(record) == set(fixed) | set(digest_fields) | {'source_sha256'}
                and all(type(record.get(name)) is type(value) and record[name] == value
                        for name, value in fixed.items())
                and all(tor.repair_digest(record[name]) for name in digest_fields),
                'TOR_GATED_PROFILE')
    tor.require(all(type(port) is int for port in record['ports']), 'TOR_GATED_PROFILE')
    tor.require(type(record['source_sha256']) is dict
                and set(record['source_sha256']) == set(SOURCES), 'TOR_GATED_SOURCE')
    for name in SOURCES:
        source = Path('/' + Path(name).name) if inside else WORKSPACE / name
        source_bytes(source, record['source_sha256'][name])
    tool_root = Path('/tools') if inside else WORKSPACE / '.local/tools/s23-acquisition'
    for alias, target in TOOL_ALIASES.items():
        tor.require((tool_root / alias).resolve(strict=True) == tool_root / target,
                    'TOR_GATED_TOOL_ALIAS')
    for relative, expected in TOOL_SHA256.items():
        source = Path('/tools') / relative if inside else WORKSPACE / '.local/tools/s23-acquisition' / relative
        source_bytes(source, expected)
    if phase in FINANCIAL:
        source_bytes(CONTROLLER, record['controller_sha256'])
        authority = tor.repair_json(checked_bytes(AUTHORITY, (2 * 1024 * 1024 if successor
                                                            else 256 * 1024),
                                                  record['authority_sha256']))
        tor.require(not successor or authority.get('schema') ==
                    ('cec-pndr-s23-gated-authority-v3' if recovery else 'cec-pndr-s23-gated-authority-v2'),
                    'TOR_GATED_AUTHORITY')
        financial_authority(authority, record,
                            authority_selector(record, inside=inside) if successor else None)
    elif successor_read:
        authority = (tor.repair_json(checked_bytes(AUTHORITY, 2 * 1024 * 1024))
                     if prospective_authority is None else prospective_authority)
        selector = authority_selector(record, inside=inside)
        if recovery:
            active_recovery_authority(authority, record, selector)
        else:
            active_authority(authority, record, selector, 'provider-observation', read=True)
    checked_bytes(REPAIR, 16384, record['tor_repair_pin_sha256'], private=False)
    if inside:
        checked_bytes('/tools/tor-0.4.9.14/src/app/tor', 128 * 1024 * 1024,
                      TOR_SHA256, private=False)
    else:
        tor.require(tor.repair_executable(REPAIR).name == TOR_SHA256, 'TOR_GATED_BINARY')
    backend = tor.repair_json(checked_bytes(profile['backends_file'], 8192,
                                          record['backends_sha256']))
    tor.require(set(backend) == {str(port) for port in range(81, 87)}
                and all(type(value) is str and Path(value).is_absolute()
                        and len(value.encode()) < 108 for value in backend.values())
                and len(set(backend.values())) == 6,
                'TOR_GATED_MAPPING')
    mapping_root = profile['root'] if phase == 'qualification' else ORIGINAL
    expected = {str(port): str(mapping_root / 'p' / role / 'm.sock')
                for port, role in ((81, 'sa'), (82, 'ra'), (83, 'sb'), (84, 'rb'))}
    exact_history = recovery and record.get('attempt_index') in (22, 23) and record.get('stage') == 'cold'
    expected.update({'85': str(mapping_root / ('u/history.sock' if exact_history else 'a/v000/api.sock')),
                     '86': str(mapping_root / 'u/public.sock')})
    tor.require(backend == expected, 'TOR_GATED_MAPPING')
    config = tor.repair_json(checked_bytes(profile['runtime_config'], 32768,
                                         record['runtime_config_sha256']))
    selection = tor.repair_json(checked_bytes(profile['runtime_selection'], 32768,
                                            record['runtime_selection_sha256']))
    if phase != 'qualification':
        tor.require(config.get('schema') == 'cec-pndr-s23-rescue-runtime-v1'
                    and config.get('root') == str(ORIGINAL)
                    and config.get('run') == str(ORIGINAL / 'n')
                    and config.get('private_api_root') == str(ORIGINAL / 'a')
                    and config.get('tor_state') == record['state']
                    and config.get('tor_backends_file') == record['backends_file']
                    and type(config.get('mapping_generation')) is int
                    and config['mapping_generation'] == 9
                    and type(config.get('service_mapping_generation')) is int
                    and config['service_mapping_generation'] == 8
                    and config.get('runtime_selection') == record['runtime_selection']
                    and config.get('runtime_selection_sha256') == record['runtime_selection_sha256']
                    and config.get('tor_repair_pin') == str(REPAIR)
                    and config.get('tor_repair_pin_sha256') == record['tor_repair_pin_sha256']
                    and selection.get('schema') == 'cec-pndr-s23-executable-selection-v1'
                    and selection.get('run') == config['run']
                    and selection.get('reviewed_selection_file') ==
                        (profile['runtime_selection'].name.replace(
                            'native-runtime-', 'runtime-selection-review-', 1) if recovery
                         else 'runtime-selection-review-gated-completion-01.json' if phase in FINANCIAL
                         else 'runtime-selection-review-renewed-05.json'),
                    'TOR_GATED_RUNTIME')
    else:
        tor.require(config == {'schema': 'cec-pndr-s23-gated-disposable-runtime-v1',
                              'root': str(profile['root']), 'state': record['state'],
                              'backends_file': record['backends_file']}
                    and selection == {'schema': 'cec-pndr-s23-gated-disposable-origin-v1',
                                      'root': str(profile['root']), 'created_before_tor': True}
                    and selection.get('created_before_tor') is True,
                    'TOR_GATED_ORIGIN')
    return record


def arguments(record, seconds, prepare, control_name, mapping_generation, config_generation,
              state=None, endpoints=None, *, inside=False):
    tor.require(type(seconds) is int and seconds == record['seconds'] and prepare is False
                and control_name == record['control_name']
                and type(mapping_generation) is int
                and mapping_generation == record['mapping_generation']
                and type(config_generation) is int and config_generation == 3,
                'TOR_GATED_ARGUMENTS')
    tor.require((inside and state is None and endpoints is None) or
                (not inside and str(state) == record['state']
                 and str(endpoints) == record['backends_file']), 'TOR_GATED_ARGUMENTS')
