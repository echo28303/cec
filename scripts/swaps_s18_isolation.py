#!/usr/bin/env python3
"""Exact S18 saved-material view; namespace isolation is owned by bubblewrap."""
from __future__ import annotations

import json
import hashlib
import importlib.util
import fcntl
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys

C = Path(__file__).resolve().parents[1]
_roots_spec = importlib.util.spec_from_file_location('s18_view_roots', Path(__file__).with_name('swaps_s18_roots.py'))
_roots = importlib.util.module_from_spec(_roots_spec)
_roots_spec.loader.exec_module(_roots)
C, R2, R3 = _roots.C, _roots.R2, _roots.R3
ROOT = _roots.selected_root()
DENIED = ('w/p', 'w/q', 'w/r', 'w/validator3', 'fixture-inputs', 'service-inputs',
          'core/actors', 'identities.json', 'trade.json', 'requests', 'results')
PUBLIC_FILES = ('runtime.json', 'controller-parent.json', 'original-owner-offline.json', 'clock',
    'native/manifest.json', 'native/engine-genesis.json', 'native/pndr-local-authorization.json',
    'native/profile/initialization-trust.json', 'native/profile/nam-parameters.bin',
    'native/profile/nam-verifier.bin', 'native/profile/Cargo.lock',
    # Enrolled provider bootstrap and bounded discovery READ descriptors;
    # original financial custody, provider keys and databases stay excluded.
    'q/enrollment', 'q/original-recovery-kit', 'q/own-receive-enrollment',
    'q/own-receive-original', 'q/sender-original',
    'q/sa/config', 'q/sb/config', 'q/ra/config', 'q/rb/config',
    'core/data/bitcoin.conf', 'core/data/regtest/.cookie')
PUBLIC_SOCKETS = ('q/c.sock', 'q/sa/m.sock', 'q/sb/m.sock', 'q/ra/m.sock', 'q/rb/m.sock')
WRITABLE = ('restored', 'recovery-checks', 'resident-1', 'receipt-exports',
            'recovery-results', 'recovery-inputs/native-check', 'ipc')
ROOT_RESULTS = ('package-import.json', 'inactive-native-import.json',
                'native-activation-complete.json')
CORE_FDS = ('CEC_SWAPS_S18_CORE_CMDLINE_FD', 'CEC_SWAPS_S18_CORE_STAT_FD',
            'CEC_SWAPS_S18_CORE_EXE_FD')
OUTER_CAPS = (1 << 21) | (1 << 8)  # Namespace-local SYS_ADMIN and SETPCAP.
PRIMARY_WINDOW_AUTHORIZATION_SHA256 = '9447e519bb3be6426d7a6125a21ad6b46b6e91e24409fbd7bce51dcdadb01a0c'
PRIMARY_ADDITIONAL_AUTHORIZATION_SHA256 = '7acc5664e91854ab1bd10cc038c985cf75663c74b9019fcbf909b1db72766638'
STANDING_AUTHORITY_SHA256 = '6e7df53d7747be8727140c2744d63e66145d8c4bfc2fd63c10ae45ad12089b82'


def need(value, code):
    if not value:
        raise RuntimeError(code)


def checked(path: Path, kind: str):
    """Inspect identity and path spelling without reading retained journals."""
    need(path.is_absolute() and path.resolve(strict=True) == path, 'S18_VIEW_CANONICAL_SOURCE')
    for parent in (path, *path.parents):
        need(not parent.is_symlink(), 'S18_VIEW_SOURCE_SYMLINK')
    info = path.lstat()
    predicate = {'file': stat.S_ISREG, 'directory': stat.S_ISDIR, 'socket': stat.S_ISSOCK}[kind]
    need(predicate(info.st_mode) and info.st_uid == os.geteuid(), 'S18_VIEW_SOURCE_KIND_OR_OWNER')
    return info


def directory(path: Path):
    missing = []
    current = path
    while not current.exists():
        missing.append(current)
        current = current.parent
    for current in reversed(missing):
        current.mkdir(mode=0o700)
    info = checked(path, 'directory')
    need(stat.S_IMODE(info.st_mode) == 0o700, 'S18_VIEW_PRIVATE_DIRECTORY')


def checked_tree(path: Path):
    checked(path, 'directory')
    for current, dirs, files in os.walk(path, followlinks=False):
        for name in dirs:
            checked(Path(current) / name, 'directory')
        for name in files:
            checked(Path(current) / name, 'file')


def recovery_ipc_identity(root, empty=False):
    path = root / 'ipc'
    info = checked(path, 'directory')
    need(stat.S_IMODE(info.st_mode) == 0o700, 'S18_VIEW_PRIVATE_RECOVERY_IPC')
    filesystem = subprocess.check_output(['/usr/bin/stat', '-f', '-c', '%t', str(path)],
        stderr=subprocess.PIPE, timeout=2).strip()
    need(filesystem == b'1021994', 'S18_VIEW_RECOVERY_IPC_TMPFS')
    if empty:
        need(not any(path.iterdir()), 'S18_VIEW_RECOVERY_IPC_INITIAL_EMPTY')
    return info.st_dev, info.st_ino


def namespace_context():
    status = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
    caps = {name: int(status[name], 16) for name in ('CapEff', 'CapPrm', 'CapInh', 'CapAmb', 'CapBnd')}
    context = dict(user=os.readlink('/proc/self/ns/user'), uid=os.geteuid(), gid=os.getegid(),
        uid_map=Path('/proc/self/uid_map').read_text(), gid_map=Path('/proc/self/gid_map').read_text())
    same_userns = context['uid'] == 0
    if same_userns:
        # Bubblewrap retains only these two namespace-local capabilities across
        # exec in all five sets; the final shim clears every set before work.
        need(context['gid'] == 0 and all(value == OUTER_CAPS for value in caps.values())
             and int(status['NoNewPrivs']) == 1, 'S18_VIEW_EXACT_OUTER_NAMESPACE_CAPS')
        for name in ('uid_map', 'gid_map'):
            rows = [list(map(int, line.split())) for line in context[name].splitlines()]
            need(len(rows) == 1 and len(rows[0]) == 3 and rows[0][0] == 0
                 and rows[0][1] > 0 and rows[0][2] == 1, 'S18_VIEW_SINGLE_OPERATOR_NAMESPACE_MAP')
    return context, same_userns


def selected_view_directory(root, continuation_selection=None):
    if continuation_selection is None:
        return root / 'recovery-view'
    selection = continuation_selection
    r2 = (root == ROOT == R2 and type(selection) is dict
         and selection.get('schema') == 'cec-swaps-s18-recovery-continuation-v1'
         and type(selection.get('sequence')) is int and 5 <= selection['sequence'] <= 20
         and selection.get('stage') == 'captured-inactive-recovery'
         and selection.get('root') == str(root))
    r3 = (root == ROOT == R3 and type(selection) is dict
          and selection.get('schema') == 'cec-swaps-s18-r3-funded-continuation-v1'
          and type(selection.get('sequence')) is int and selection['sequence'] >= 22
          and (selection.get('stage') == 'restored-ready-before-claims'
               or (selection.get('stage') == 'bitcoin-claim-confirmed-before-native-claim' and selection['sequence'] >= 25)
               or (selection.get('stage') == 'public-secret-observed-manual-denial-before-native-review' and selection['sequence'] >= 26)
               or (selection.get('stage') == 'accepted-native-claim-uncertain-before-payout' and selection['sequence'] >= 27))
          and selection.get('root') == str(root))
    # The controller owns unique-use admission and the immediate stopped cut;
    # this selector only routes its already validated view and immutable DATA.
    need(r2 or r3, 'S18_VIEW_EXACT_RECOVERY_CONTINUATION')
    # Only public, independently pinned records select the new view. The old
    # view and its inactive-import outputs remain in place; none are copied.
    for relative, field, schema in (
            ('original-owner-offline.json', 'original_owner_offline_sha256',
             'cec-swaps-s18-device-loss-v1'),
            ('recovery-view/prepared.json', 'recovery_view_prepared_sha256',
             'cec-swaps-s18-recovery-view-v1')):
        expected = selection.get(field)
        need(type(expected) is str and re.fullmatch(r'[0-9a-f]{64}', expected) is not None,
             'S18_VIEW_CONTINUATION_DIGEST')
        path = root / relative
        info = checked(path, 'file')
        need(0 < info.st_size <= 65536, 'S18_VIEW_CONTINUATION_RECORD_BOUND')
        raw = path.read_bytes()
        need(len(raw) == info.st_size and hashlib.sha256(raw).hexdigest() == expected,
             'S18_VIEW_CONTINUATION_RECORD_CHANGED')
        value = json.loads(raw)
        need(type(value) is dict and value.get('schema') == schema
             and value.get('root') == str(root), 'S18_VIEW_CONTINUATION_RECORD_SCOPE')
        if field == 'recovery_view_prepared_sha256':
            need(value.get('public_root') == str(root / 'recovery-view/public-root'),
                 'S18_VIEW_ORIGINAL_PUBLIC_ROOT')
    return root / (f"recovery-view-live-{selection['sequence']:04}" if r3
                   else f"recovery-view-primary-{selection['sequence']:02}")


def _primary_window_reader(root, path):
    spec = importlib.util.spec_from_file_location('s18_view_continuation_window',
        Path(__file__).with_name('swaps_s18_continuation.py'))
    renewal = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(renewal)
    return renewal.primary_operational_window(root, path)


def primary_window_metadata(root, selected):
    if selected is None or 'operational_window' not in selected:
        return ()
    number = next((n for n in (2, 3, 4) if selected.get('operational_window')
                   == str(root / f'primary-continuations/window-{n:04}.json')), None)
    need(number is not None, 'S18_VIEW_EXACT_PRIMARY_WINDOW_PATH')
    window = root / f'primary-continuations/window-{number:04}.json'
    grant = root.parent / 'fresh-attempts/primary-0005.json'
    authorization = root / 'primary-continuations/authorization-window-0002.json' if number == 2 else grant
    authorization_sha = PRIMARY_WINDOW_AUTHORIZATION_SHA256 if number == 2 else PRIMARY_ADDITIONAL_AUTHORIZATION_SHA256
    need(root == ROOT == R2 and selected.get('schema') == 'cec-swaps-s18-recovery-continuation-v1'
         and type(selected.get('sequence')) is int and 8 <= selected['sequence'] <= 20
         and (number == 2 or selected['sequence'] >= 11)
         and selected.get('operational_authorization') == str(authorization)
         and selected.get('operational_authorization_sha256') == authorization_sha
         and type(selected.get('reset_operational_window')) is bool,
         'S18_VIEW_EXACT_PRIMARY_WINDOW_SELECTION')
    active = _primary_window_reader(root, window)
    need(active is not None and Path(active['path']) == window
         and active['window']['authorization_sha256'] == authorization_sha,
         'S18_VIEW_ACTIVE_PRIMARY_WINDOW')
    if selected['reset_operational_window']:
        need('operational_window_sha256' not in selected
             and ((number == 2 and selected['sequence'] == 8)
                  or (number in (3, 4) and selected['sequence'] >= 11
                      and type(selected.get('previous_operational_window_sha256')) is str
                      and re.fullmatch(r'[0-9a-f]{64}', selected['previous_operational_window_sha256']) is not None)),
             'S18_VIEW_PRIMARY_RESET_WITHOUT_FUTURE_HASH')
    else:
        need(selected.get('operational_window_sha256') == active['sha256'],
             'S18_VIEW_PRIMARY_WINDOW_PIN')
    metadata = [str(authorization.relative_to(root)) if number == 2 else str(authorization),
                str(window.relative_to(root))]
    if selected['sequence'] >= 11 and str(grant) not in metadata:
        metadata.append(str(grant))
    return tuple(metadata)


def _standing_authority_reader(root):
    spec = importlib.util.spec_from_file_location('s18_view_standing_authority',
        Path(__file__).with_name('swaps_s18_authority.py'))
    authority = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(authority)
    return authority.validate(root, require_parent=True)


def standing_authority_metadata(root):
    if root != R3:
        return ()
    need(root == ROOT, 'S18_VIEW_SELECTED_R3_AUTHORITY')
    context = _standing_authority_reader(root)
    grant = root.parent / 'authority/standing-0001.json'
    need(context['authorization_path'] == str(grant)
         and context['authorization_sha256'] == STANDING_AUTHORITY_SHA256,
         'S18_VIEW_EXACT_STANDING_AUTHORITY')
    parent, window, use = context['parent'], context['window'], context['last_use']
    prelaunch = parent['prelaunch_selection']
    need(parent['root'] == window['root'] == use['root'] == context['prelaunch']['root'] == str(root)
         and type(window['sequence']) is int and window['sequence'] > 0
         and type(use['ordinal']) is int and use['ordinal'] >= 21
         and use['prelaunch_selection'] == prelaunch
         and window['prelaunch_selection_sha256'] == prelaunch['sha256'],
         'S18_VIEW_STANDING_CONTEXT')
    window_path = root / f"operational-windows/window-{window['sequence']:04}.json"
    use_path = root / f"live-uses/use-{use['ordinal']:04}.json"
    selected_path = Path(prelaunch['path'])
    match = re.fullmatch(r'prelaunch-selection-([0-9]+)\.json', selected_path.name)
    need(context['window_path'] == str(window_path)
         and context.get('last_use_path', str(use_path)) == str(use_path)
         and str(selected_path) == prelaunch['path'] and selected_path.parent == root
         and match is not None and int(match[1]) > 0
         and selected_path.name == f'prelaunch-selection-{int(match[1]):04}.json',
         'S18_VIEW_EXACT_STANDING_METADATA_PATHS')
    files = context['prepared']['files_sha256']
    prepared = ('artifact-bindings.json', 'offline-validation.json', 'reviewed-plan.json')
    for digest in (context['window_sha256'], context['last_use_sha256'], prelaunch['sha256'],
                   *(files[name] for name in prepared)):
        need(type(digest) is str and re.fullmatch(r'[0-9a-f]{64}', digest) is not None,
             'S18_VIEW_STANDING_METADATA_PIN')
    # Only exact public DATA joins used by the independent native reader.
    # The remaining prepared native files, parent and runtime are already RO.
    metadata = [str(grant), str(window_path.relative_to(root)), str(use_path.relative_to(root)),
                str(selected_path.relative_to(root)), *prepared]
    # The independent SDK reads the same selected chain; expose its exact
    # public records, never the directory or any original private-owner path.
    chain = context['active_window_chain']
    need(type(chain) is list and len(chain) == context['active_window']['sequence']
         and chain[0] == dict(path=str(window_path), sha256=context['window_sha256'])
         and chain[-1] == dict(path=context['active_window_path'], sha256=context['active_window_sha256']),
         'S18_VIEW_ACTIVE_WINDOW_CHAIN')
    for number, reference in enumerate(chain, 1):
        path = root / f'operational-windows/window-{number:04}.json'
        need(type(reference) is dict and set(reference) == {'path', 'sha256'}
             and reference['path'] == str(path) and type(reference['sha256']) is str
             and re.fullmatch(r'[0-9a-f]{64}', reference['sha256']) is not None,
             'S18_VIEW_ACTIVE_WINDOW_REFERENCE')
        name = str(path.relative_to(root))
        if name not in metadata:
            metadata.append(name)
    return tuple(metadata)


def _check_completed_activation(path, expected):
    need(type(expected) is str and re.fullmatch(r'[0-9a-f]{64}', expected) is not None,
         'S18_VIEW_ORIGINAL_ACTIVATION_PIN')
    info = checked(path, 'file')
    need(0 < info.st_size <= 65536, 'S18_VIEW_ORIGINAL_ACTIVATION_BOUND')
    raw = path.read_bytes()
    need(len(raw) == info.st_size and hashlib.sha256(raw).hexdigest() == expected,
         'S18_VIEW_ORIGINAL_ACTIVATION_CHANGED')
    value = json.loads(raw)
    need(value.get('schema') == 'cec-swaps-s18-native-activation-v1'
         and value.get('disk_reopened') is True and type(value.get('writer_generation')) is int
         and value['writer_generation'] > 0 and value.get('actors_started') == 0,
         'S18_VIEW_ORIGINAL_ACTIVATION_COMPLETED')


def completed_activation_projection(root, selected):
    if selected is None or selected.get('schema') != 'cec-swaps-s18-r3-funded-continuation-v1':
        return ()
    need(root == ROOT == R3 and selected.get('root') == str(root)
         and type(selected.get('sequence')) is int and selected['sequence'] >= 22
         and (selected.get('stage') == 'restored-ready-before-claims'
              or (selected.get('stage') == 'bitcoin-claim-confirmed-before-native-claim' and selected['sequence'] >= 25)
              or (selected.get('stage') == 'public-secret-observed-manual-denial-before-native-review' and selected['sequence'] >= 26)
              or (selected.get('stage') == 'accepted-native-claim-uncertain-before-payout' and selected['sequence'] >= 27)),
         'S18_VIEW_EXACT_COMPLETED_REOPEN')
    relative = 'recovery-view/public-root/native-activation-complete.json'
    path = root / relative
    expected = selected['retained'][relative]
    _check_completed_activation(path, expected)
    return ((str(path), 'native-activation-complete.json', expected),)


def accepted_operation_metadata(root, selected):
    if selected is None or selected.get('stage') != 'accepted-native-claim-uncertain-before-payout':
        return ()
    need(root == ROOT == R3 and selected.get('schema') == 'cec-swaps-s18-r3-funded-continuation-v1'
         and selected.get('root') == str(root) and type(selected.get('sequence')) is int
         and selected['sequence'] >= 27, 'S18_VIEW_ACCEPTED_OPERATION_SCOPE')
    retained = selected.get('retained')
    plan_pin = retained.get('provider-plan') if type(retained) is dict else None
    need(type(plan_pin) is str and re.fullmatch(r'[0-9a-f]{64}', plan_pin) is not None,
         'S18_VIEW_ACCEPTED_PROVIDER_PLAN_PIN')
    pin = os.environ.get('CEC_SWAPS_S18_OPERATION_SELECTION_SHA256')
    need(type(pin) is str and re.fullmatch(r'[0-9a-f]{64}', pin) is not None,
         'S18_VIEW_OPERATION_SELECTION_PIN')
    path = root / f"live-continuations/selection-{selected['sequence']:04}-{pin[:16]}.json"
    need(os.environ.get('CEC_SWAPS_S18_OPERATION_SELECTION') == str(path), 'S18_VIEW_OPERATION_SELECTION_PATH')
    info = checked(path, 'file')
    need(0 < info.st_size <= 2 * 1024 * 1024, 'S18_VIEW_OPERATION_SELECTION_BOUND')
    raw = path.read_bytes()
    need(len(raw) == info.st_size and hashlib.sha256(raw).hexdigest() == pin and json.loads(raw) == selected,
         'S18_VIEW_OPERATION_SELECTION_CHANGED')
    used_path = root / f"live-uses/use-{selected['sequence']:04}.json"
    info = checked(used_path, 'file')
    need(0 < info.st_size <= 65536, 'S18_VIEW_OPERATION_USE_BOUND')
    used = json.loads(used_path.read_bytes())
    need(used['schema'] == 'cec-swaps-s18-r3-funded-use-v1' and used['root'] == str(root)
         and type(used['ordinal']) is int and used['ordinal'] == selected['sequence']
         and used['selection'] == dict(path=str(path), sha256=pin)
         and used['parent_sha256'] == selected['parent_sha256'] and used['window_sha256'] == selected['window_sha256']
         and used['authorization_sha256'] == selected['authorization_sha256'] == STANDING_AUTHORITY_SHA256,
         'S18_VIEW_ACCEPTED_OPERATION_USE')
    reference = selected.get('scheduling_window')
    need(used.get('scheduling_window') == reference, 'S18_VIEW_OPERATION_SCHEDULING_USE')
    if reference is not None:
        values = [os.environ.get(name) for name in
                  ('CEC_SWAPS_S18_SCHEDULING_WINDOW_PATH', 'CEC_SWAPS_S18_SCHEDULING_WINDOW_SHA256')]
        need(type(reference) is dict and set(reference) == {'path', 'sha256'}
             and reference == dict(path=values[0], sha256=values[1]), 'S18_VIEW_OPERATION_SCHEDULING_SELECTION')
    plan = root / 'provider-plan'
    info = checked(plan, 'file')
    need(0 < info.st_size <= 16384
         and hashlib.sha256(plan.read_bytes()).hexdigest() == plan_pin,
         'S18_VIEW_ACCEPTED_PROVIDER_PLAN')
    return str(path.relative_to(root)), str(used_path.relative_to(root)), 'provider-plan'


class RecoveryView:
    def __init__(self, root: Path, execution_namespace=None, continuation_selection=None):
        checked(root, 'directory')
        selected_directory = selected_view_directory(root, continuation_selection)
        standing_metadata = standing_authority_metadata(root)
        operation_metadata = accepted_operation_metadata(root, continuation_selection)
        self.projections = completed_activation_projection(root, continuation_selection)
        self.namespace, self.same_userns = namespace_context()
        self.execution_namespace = execution_namespace
        if execution_namespace is not None:
            execution_namespace.check()
            need(self.same_userns, 'S18_VIEW_SHARED_NAMESPACE_CONTROLLER')
        self.root = root
        self.directory = selected_directory
        need(not os.path.lexists(self.directory), 'S18_VIEW_NEVER_REPLACE_RETAINED_VIEW')
        self.recovery_ipc_identity = recovery_ipc_identity(root, empty=True)
        directory(self.directory)
        self.public_root = self.directory / 'public-root'
        directory(self.public_root)
        self.prepared_report = self.directory / 'prepared.json'
        self.cleanup_report = self.directory / 'cleanup.json'
        self.bindings = []
        self.closed = False
        for relative in PUBLIC_FILES:
            self.add(relative, 'file')
        for relative in standing_metadata:
            self.add(relative, 'file')
        for relative in operation_metadata:
            self.add(relative, 'file')
        primary_metadata = primary_window_metadata(root, continuation_selection)
        for relative in primary_metadata:
            self.add(relative, 'file')
        if not primary_metadata and os.environ.get('CEC_SWAPS_S18_WINDOW_SHA256'):
            need(root == R2, 'S18_VIEW_R2_WINDOW_SCOPE')
            window = Path(os.environ.get('CEC_SWAPS_S18_WINDOW_PATH',
                str(root / 'continuations/window-0002.json')))
            number = next((n for n in (2, 3, 4)
                if window == root / f'continuations/window-{n:04}.json'), None)
            need(number is not None, 'S18_VIEW_EXACT_OPERATIONAL_WINDOW')
            metadata = {'continuations/authorization.json', 'continuations/authorization-0002.json'}
            if number > 2:
                metadata.add('continuations/authorization-0003.json')
            for n in range(2, number + 1):
                relative = f'continuations/window-{n:04}.json'
                metadata.add(relative)
                value = json.loads((root / relative).read_bytes())
                first = value['first_sequence']
                need(type(first) is int and 6 <= first <= 20, 'S18_VIEW_WINDOW_FIRST_SEQUENCE')
                relative = f'continuations/use-{first:04}.json'
                metadata.add(relative)
                used = json.loads((root / relative).read_bytes())
                selection = Path(used['selection'])
                need(selection.parent == root / 'continuations'
                     and selection.resolve(strict=True) == selection, 'S18_VIEW_WINDOW_FIRST_SELECTION')
                metadata.add(str(selection.relative_to(root)))
            selected = os.environ.get('CEC_SWAPS_S18_DISCOVERY_SELECTION')
            if selected:
                selection = Path(selected)
                need(selection.parent == root / 'continuations'
                     and selection.resolve(strict=True) == selection, 'S18_VIEW_CURRENT_SELECTION')
                value = json.loads(selection.read_bytes())
                sequence = value['sequence']
                need(type(sequence) is int and 6 <= sequence <= 20, 'S18_VIEW_CURRENT_SEQUENCE')
                metadata.update((str(selection.relative_to(root)), f'continuations/use-{sequence:04}.json'))
                if sequence > 10:
                    metadata.add('continuations/authorization-0003.json')
            for relative in sorted(metadata):
                self.add(relative, 'file')
        clock = checked(root / 'clock', 'file')
        need(clock.st_size == 8, 'S18_VIEW_EIGHT_BYTE_CLOCK')
        self.clock_identity = (clock.st_dev, clock.st_ino)
        for relative in ('history', 'recovery-inputs', 'checkpoints'):
            self.add(relative, 'directory')
        for owner in ('p', 'q', 'r'):
            for name in ('receive-bundle', 'change-bundle', 'receive-key.cipher', 'change-key.cipher'):
                self.add(f'public-contacts/{owner}/{name}', 'file')
        # multi_routes::initialize hashes the full actual receive ciphertext.
        # A signed bundle's owner field is a different identity.
        cipher = root / 'public-contacts/p/receive-key.cipher'
        need(0 < cipher.stat().st_size <= 65536, 'S18_VIEW_CONTACT_BOUND')
        self.alice_digest = hashlib.sha256(cipher.read_bytes()).hexdigest()
        self.add(f'q/routes/{self.alice_digest}/enrollment', 'file')
        for relative in PUBLIC_SOCKETS:
            self.add(relative, 'socket')
        for relative in WRITABLE:
            directory(root / relative)
            self.add(relative, 'directory', writable=True)
        # q contains generated scratch only. Individual mounts below expose the
        # exact original socket/config/enrollment files, never provider DBs/keys.
        directory(self.public_root / 'q')
        self.write_report(self.prepared_report, dict(schema='cec-swaps-s18-recovery-view-v1',
            root=str(root), public_root=str(self.public_root), alice_digest=self.alice_digest,
            denied=list(DENIED), bindings=[dict(path=r, kind=k, writable=w) for r, k, w in self.bindings],
            private_pid=True, private_proc=True, source_wallets_copied=False,
            same_user_namespace=self.same_userns, namespace=self.namespace, q_scratch='tmpfs',
            execution_namespace=(None if self.execution_namespace is None else
                self.execution_namespace.context),
            **({'projections': [dict(source=source, path=str(root / relative), sha256=expected)
                for source, relative, expected in self.projections]} if self.projections else {}),
            root_results={name: str(self.result_path(name)) for name in ROOT_RESULTS}))

    def add(self, relative, kind, writable=False):
        source = self.root / relative
        if Path(relative).is_absolute():
            # Exact immutable public grants outside the hidden run root grant
            # no general external-file or source-custody mount route.
            old = self.root == R2 and source == self.root.parent / 'fresh-attempts/primary-0005.json'
            standing = self.root == R3 and source == self.root.parent / 'authority/standing-0001.json'
            need((old or standing) and kind == 'file' and not writable,
                 'S18_VIEW_EXACT_EXTERNAL_PRIMARY_GRANT')
            info = checked(source, 'file')
            expected = STANDING_AUTHORITY_SHA256 if standing else PRIMARY_ADDITIONAL_AUTHORIZATION_SHA256
            need(0 < info.st_size <= (4 if standing else 2) * 1024 * 1024
                 and hashlib.sha256(source.read_bytes()).hexdigest() == expected,
                 'S18_VIEW_EXTERNAL_PRIMARY_GRANT_PIN')
            self.bindings.append((str(source), kind, False))
            return
        if kind == 'directory':
            checked_tree(source)
        else:
            checked(source, kind)
        directory((self.public_root / relative).parent)
        if kind == 'directory':
            directory(self.public_root / relative)
        self.bindings.append((relative, kind, writable))

    @staticmethod
    def write_report(path, value):
        raw = json.dumps(value, sort_keys=True, separators=(',', ':')).encode()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as output:
            output.write(raw)
            output.flush()
            os.fsync(output.fileno())

    def result_path(self, relative):
        need(relative in ROOT_RESULTS, 'S18_VIEW_SELECTED_ROOT_RESULT')
        return self.public_root / relative

    def wrapper(self, argv):
        need(not self.closed and argv, 'S18_VIEW_CLOSED_OR_EMPTY_COMMAND')
        need(namespace_context() == (self.namespace, self.same_userns), 'S18_VIEW_NAMESPACE_CHANGED')
        clock = checked(self.root / 'clock', 'file')
        need(clock.st_size == 8 and (clock.st_dev, clock.st_ino) == self.clock_identity,
             'S18_VIEW_CLOCK_INODE_CHANGED')
        need(recovery_ipc_identity(self.root) == self.recovery_ipc_identity,
             'S18_VIEW_RECOVERY_IPC_CHANGED')
        # The old root is hidden before the selected original bind sources are
        # installed. Bubblewrap resolves sources through its retained old root.
        args = ['/usr/bin/bwrap', '--ro-bind', '/', '/', '--dev', '/dev']
        if self.execution_namespace is not None:
            args += self.execution_namespace.bwrap_args()
        elif not self.same_userns:
            args += ['--unshare-user']
        args += ['--unshare-pid', '--proc', '/proc', '--die-with-parent',
            '--new-session', '--tmpfs', '/tmp', '--chdir', str(self.root),
            '--bind', str(self.public_root), str(self.root), '--perms', '0700',
            '--tmpfs', str(self.root / 'q'), '--perms', '0700',
            '--tmpfs', str(self.root / 'public-contacts')]
        # External recipient pins require a RAM-backed parent. Preserve every
        # existing contact byte through the individual read-only mounts below.
        for owner in ('p', 'q', 'r'):
            args += ['--perms', '0700', '--dir', str(self.root / 'public-contacts' / owner)]
        if self.execution_namespace is not None:
            args += ['--setenv', 'CEC_SWAPS_S18_SAME_USERNS', self.execution_namespace.user_namespace,
                '--setenv', 'CEC_SWAPS_S18_EXECUTION_UID', '1000']
        else:
            args += ['--cap-drop', 'ALL']
        if self.same_userns and self.execution_namespace is None:
            args += ['--cap-add', 'CAP_SETPCAP', '--setenv',
                     'CEC_SWAPS_S18_SAME_USERNS', self.namespace['user']]
        for relative, kind, writable in self.bindings:
            source = self.root / relative
            checked(source, kind)
            args += ['--bind' if writable else '--ro-bind', str(source), str(source)]
        for source, relative, expected in getattr(self, 'projections', ()):
            _check_completed_activation(Path(source), expected)
            args += ['--ro-bind', source, str(self.root / relative)]
        args += ['--bind', str(self.directory), str(self.directory),
            '--setenv', 'CEC_NAM_NATIVE_READY_LAUNCHER', 'bwrap-private-pid',
            '--']
        command = [sys.executable, '-B', str(Path(__file__).resolve()), '--exec', str(self.root), *map(str, argv)]
        if self.execution_namespace is not None:
            command = self.execution_namespace.drop_command(command)
        elif self.same_userns:
            shim = Path(__file__).with_name('swaps_s18_cap_drop.py').resolve(strict=True)
            checked(shim, 'file')
            command = [sys.executable, '-B', str(shim), '--', *command]
        args += command
        return args

    def cleanup(self, stopped):
        """Record actual supervisor cleanup; retained saved/restored data stays."""
        need(type(stopped) is list and all(type(row) is dict for row in stopped), 'S18_VIEW_TYPED_STOP_ROWS')
        need(not self.closed, 'S18_VIEW_ALREADY_CLOSED')
        self.closed = True
        self.write_report(self.cleanup_report, dict(schema='cec-swaps-s18-recovery-view-cleanup-v1',
            stopped=stopped, retained_saved_and_restored=True, host_mounts_created=False))
        return self.cleanup_report


def prepare(root, execution_namespace=None, continuation_selection=None):
    root = Path(root)
    need(root == ROOT and root in (R2, R3), 'S18_VIEW_EXACT_ROOT')
    return RecoveryView(root, execution_namespace, continuation_selection)


def exec_guest(root, argv):
    """Close inherited source descriptors before any native/recovery code runs."""
    need(argv and Path(root).is_absolute(), 'S18_VIEW_EXEC_ARGUMENTS')
    keep = {0, 1, 2}
    core = [os.environ.get(name) for name in CORE_FDS]
    if any(value is not None for value in core):
        need(all(value is not None for value in core)
             and os.environ.get('CEC_SWAPS_S18_SAME_USERNS') == os.readlink('/proc/self/ns/user'),
             'S18_VIEW_CORE_SAME_USER_NAMESPACE')
        status = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
        expected_uid = 1000 if os.environ.get('CEC_SWAPS_S18_EXECUTION_UID') == '1000' else 0
        need(os.geteuid() == expected_uid and all(int(status[name], 16) == 0 for name in
             ('CapEff', 'CapPrm', 'CapInh', 'CapAmb', 'CapBnd')) and int(status['NoNewPrivs']) == 1,
             'S18_VIEW_CORE_CAPS_CLEARED')
        pids = set()
        for value, kind in zip(core, ('cmdline', 'stat', 'exe')):
            descriptor = int(value)
            need(descriptor > 2 and descriptor not in keep, 'S18_VIEW_CORE_DESCRIPTOR')
            target = os.readlink(f'/proc/self/fd/{descriptor}')
            match = re.fullmatch(r'/proc/([1-9][0-9]*)/' + kind, target)
            need(match is not None, 'S18_VIEW_CORE_KERNEL_FILE')
            pids.add(match[1])
            flags = fcntl.fcntl(descriptor, fcntl.F_GETFL)
            info = os.fstat(descriptor)
            if kind == 'exe':
                need(stat.S_ISLNK(info.st_mode) and flags & os.O_PATH and flags & os.O_NOFOLLOW,
                     'S18_VIEW_CORE_EXE_LINK_HANDLE')
            else:
                need(stat.S_ISREG(info.st_mode) and not flags & os.O_PATH
                     and flags & os.O_ACCMODE == os.O_RDONLY, 'S18_VIEW_CORE_READONLY_FILE')
            keep.add(descriptor)
        need(len(pids) == 1, 'S18_VIEW_CORE_ONE_PROCESS')
    selected = os.environ.get('CEC_NAM_NATIVE_READY_FD')
    if selected is not None:
        descriptor = int(selected)
        need(descriptor > 2, 'S18_VIEW_READY_DESCRIPTOR')
        channel = socket.socket(fileno=descriptor)
        need(channel.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_STREAM,
             'S18_VIEW_READY_SOCKET')
        channel.detach()
        keep.add(descriptor)
    for entry in Path('/proc/self/fd').iterdir():
        descriptor = int(entry.name)
        if descriptor not in keep:
            try:
                os.close(descriptor)
            except OSError:
                pass
    os.execvpe(argv[0], argv, os.environ)


if __name__ == '__main__':
    need(len(sys.argv) >= 4 and sys.argv[1] == '--exec', 'S18_VIEW_INTERNAL_EXEC_ONLY')
    exec_guest(sys.argv[2], sys.argv[3:])
