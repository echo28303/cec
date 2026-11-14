#!/usr/bin/env python3
"""Finite staged B04 owner of ONE retained financial-01 fixture.

No builds, automatic duty retries, replacement cases or private-store copies.
The maintained B06 empty-filesystem/loopback launcher primitives are reused.
Every stage has one absolute action cutoff and >=180s for process cleanup.
"""
from __future__ import annotations
import argparse
import base64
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
ROOT = EXPECTED / '.local/dpos-b04/financial-01'
SCHEMA = 'cec-dpos-b04-artifacts-v1'
SELECTOR = 'protected_setup::dpos_b04_native::selected_financial_stage'
SELF_SPAWN = 'protected_setup::dpos_b04_native::source_denied_service_self_spawn'
CALLER = 'selected_real_clock_financial_phase'
RECOVERED_CALLER = 'recovery::selected_saved_recovery_tail'
STAGES = ('setup', 'entry', 'move', 'exit', 'handover', 'unknown', 'recover', 'payout-prepare', 'payout-prove', 'payout', 'recipient-contact-a', 'recipient-contact-b', 'recipient-contacts', 'recipient-send', 'recipient', 'onward-send', 'onward-discover', 'onward-receive', 'onward-spendability', 'onward', 'close-status', 'close')
REQUIRED = {'wallet_test', 'normal_caller', 'signed_fixture', 'helper', 'archive',
            'provider', 'coordinator', 'envelope', 'seal', 'contact', 'verifier',
            'current_discovery', 'history', 'engine', 'engine_guard', 'node',
            'view_crypto', 'view_scopes', 'view_reader'}
spec = importlib.util.spec_from_file_location('b04_safe_launcher', CHECKOUT / 'scripts/wallet-w04-w05-s01b.py')
shared = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shared)
need, sha, private_dir, pin, libraries = shared.need, shared.sha, shared.private_dir, shared.pin, shared.libraries


def write_new(path: Path, value):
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


def checked_json(path: Path, maximum=262144):
    fd = pin(path)
    try:
        info = os.fstat(fd)
        need(info.st_uid == os.getuid() and info.st_mode & 0o077 == 0 and info.st_size <= maximum,
             'bounded owner-only retained input required')
        raw = os.read(fd, maximum + 1)
        need(len(raw) <= maximum, 'retained input bound exceeded')
        return json.loads(raw), hashlib.sha256(raw).hexdigest()
    finally:
        os.close(fd)


def checked_hash(path: Path, maximum=2 * 1024 * 1024):
    fd = pin(path)
    try:
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
             and info.st_mode & 0o077 == 0 and info.st_size <= maximum,
             'bounded owner-only original file required')
        raw = os.read(fd, maximum + 1)
        need(len(raw) <= maximum, 'original file bound exceeded')
        return hashlib.sha256(raw).hexdigest()
    finally:
        os.close(fd)


def checked_recipient_original_continuation(runtime, value):
    paths = {
        'wallet': 'native/recipient-readback-wallet.json',
        'node': 'native/recipient-readback-node.json',
        'writers': 'native/recipient-readback-writers.json',
        'quote': 'native/recovery-pair-quote-recipient-send-confirm.json',
        'original_confirm': 'recovered/request-recipient-send-confirm.json',
        'original_confirm_intent': 'recovered/account/saved/recipient-send-confirm-intent.cec',
        'healthy_close': 'native/recovery-child-complete-recipient-send-readback-h44.json',
    }
    need(isinstance(value, dict) and set(value) == {
        'schema', 'decision', 'command_id', 'transaction_id_hex', 'files_sha256'}
         and value['schema'] == 'cec-dpos-b04-recipient-original-decision-v1'
         and value['decision'] in ('continue_exact_pending', 'adopt_actual_receipt'),
         'explicit exact-original recipient decision required')
    command_id, transaction = value['command_id'], value['transaction_id_hex']
    for identifier, length in ((command_id, 32), (transaction, 64)):
        need(isinstance(identifier, str) and len(identifier) == length
             and all(c in '0123456789abcdef' for c in identifier), 'canonical original identity required')
    fd = pin(runtime / 'retained/recipient-send-command')
    try:
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
             and info.st_mode & 0o077 == 0 and info.st_size == 32,
             'exact retained owner-private command material required')
        material = os.read(fd, 33)
        need(len(material) == 32 and material[:16].hex() == command_id,
             'decision must name the same retained original command')
    finally:
        os.close(fd)
    hashes = value['files_sha256']
    need(isinstance(hashes, dict) and set(hashes) == set(paths), 'exact seven original file pins required')
    for name, relative in paths.items():
        need(hashes[name] == checked_hash(runtime / relative), 'recipient original file pin changed')
    wallet, _ = checked_json(runtime / paths['wallet'])
    node, _ = checked_json(runtime / paths['node'])
    writers, _ = checked_json(runtime / paths['writers'])
    quote, _ = checked_json(runtime / paths['quote'])
    close, _ = checked_json(runtime / paths['healthy_close'])
    def pinned(row, key, name):
        need(row.get(key) == {'path': str(ROOT / paths[name]), 'sha256_hex': hashes[name]},
             'recipient observation cross-binding changed')
    for name in ('quote', 'original_confirm', 'original_confirm_intent', 'healthy_close'):
        pinned(wallet, name, name)
    pinned(writers, 'wallet', 'wallet')
    pinned(writers, 'node', 'node')
    need(wallet.get('schema') == 'cec-dpos-b04-recipient-wallet-readback-v1'
         and wallet.get('command_id') == command_id, 'exact owning wallet observation required')
    response = wallet['response']
    need(response.get('schema') == 'cec-wallet-runtime-ipc-v1' and response.get('status') == 'observed'
         and response.get('error_code') is None and response.get('command_id') == command_id,
         'successful same-command owning Query required')
    contact = response['contact_payment']
    operation = contact['operation']
    need(contact.get('result') == 'operation' and operation.get('command_id') == command_id
         and operation.get('activity_id') == f'outgoing:{command_id}'
         and operation.get('direction') == 'outgoing' and operation.get('transaction_id_hex') == transaction
         and operation.get('verified_height') == 43 and operation.get('financial') == 'outcome_uncertain'
         and operation.get('freshness') == 'cached' and operation.get('delivery') == 'protected'
         and operation.get('protection') == 'protected' and operation.get('initial_protection') == 'established',
         'exact uncertain protected original observation required; this is not non-delivery proof')
    need(quote.get('schema') == 'cec-dpos-b04-original-pair-quote-v1', 'retained original quote required')
    quoted = quote['response']['contact_payment']['quote']
    need(operation.get('legs') == [leg['payment'] for leg in quoted['legs']]
         and operation.get('fee') == str(quoted['fee'])
         and operation.get('request_id') == quoted['request_id'], 'original quote terms changed')
    query = {'command': 'contact_payment', 'operation': {'operation': 'query', 'command_id': command_id}}
    input_relative = 'native/recovery-input-recipient-send-readback-h44-continue-0047.json'
    output_relative = 'native/recovery-output-recipient-send-readback-h44.json'
    owning_input, input_hash = checked_json(runtime / input_relative, 2 * 1024 * 1024)
    owning_output, output_hash = checked_json(runtime / output_relative, 2 * 1024 * 1024)
    need(close.get('schema') == 'cec-dpos-b04-child-complete-v1' and close.get('child_exit') == 'SUCCESS'
         and close.get('label') == 'recipient-send-readback-h44' and close.get('role') == 'recovered'
         and close.get('command') == query and close.get('input_path') == str(ROOT / input_relative)
         and close.get('output_path') == str(ROOT / output_relative)
         and close.get('input_sha256') == input_hash and close.get('output_sha256') == output_hash
         and owning_input.get('phase') == 'execute' and owning_input.get('command') == query
         and owning_input.get('quote_confirm') is None and owning_output == response,
         'healthy-close receipt must authenticate the exact read-only owning response')
    need(node.get('ok') is True and node.get('code') is None
         and node['data'].get('tx_id_hex') == transaction, 'actual same-transaction Node status required')
    need(writers.get('schema') == 'cec-dpos-b04-recipient-writer-readback-v1'
         and writers.get('command_id') == command_id and writers.get('transaction') == transaction
         and writers.get('height') == 43 and writers.get('signed_successor') == 44
         and writers.get('departed_writer_opened') is False
         and writers.get('financial_continuation_authorized') is False,
         'same F43/cut44 surviving-writer DATA required')
    rows = writers['writers']
    need(len(rows) == 3 and len({row['slot'] for row in rows}) == 3
         and all(type(row['slot']) is int and 0 <= row['slot'] < 4
                 and row.get('height') == 43 and row.get('signing_halted') is False for row in rows),
         'three distinct healthy current survivor observations required')
    data = node['data']
    if value['decision'] == 'continue_exact_pending':
        counts = ('ordinary_intents', 'ordinary_unsigned_intents', 'ordinary_votes',
                  'financial_continuations', 'financial_unsigned_continuations', 'financial_votes',
                  'outbox_rows', 'pending_outbox_rows', 'reservation_history_rows',
                  'authority_reservation_history_rows', 'active_reservation_rows', 'restriction_count')
        flags = ('has_any_original_duty', 'payment_known', 'fact_known', 'local_reservation', 'financial_dependency')
        need(data.get('status') == 'UNKNOWN' and data.get('receipt_b64') is None
             and data.get('checkpoint_height') is None and data.get('last_error') is None
             and all(all(type(row.get(key)) is int and row[key] == 0 for key in counts)
                     and all(row.get(key) is False for key in flags) for row in rows),
             'continue decision must pin actual uncertain Node/writer observations; no absence inference')
    else:
        encoded = data.get('receipt_b64')
        need(data.get('status') in ('FINAL_NOT_YET_SPENDABLE', 'CHECKPOINTED')
             and isinstance(encoded, str) and 0 < len(encoded) <= ((65536 + 2) // 3) * 4,
             'adoption requires actual Node receipt evidence, never UNKNOWN')
        receipt, _ = checked_json(runtime / 'native/recipient-send-submit-1-durable-receipt')
        need(receipt.get('tx_id_hex') == transaction and receipt.get('receipt_b64') == encoded,
             'adoption requires the exact same-transaction durable receipt bytes')
        decoded = base64.b64decode(encoded, validate=True)
        need(0 < len(decoded) <= 65536 and base64.b64encode(decoded).decode('ascii') == encoded,
             'actual receipt must have bounded canonical bytes; native verification remains mandatory')
    return value


def add_wallet_predecessor_verifier(files, runtime):
    """Mount the exact immutable verifier retained by current01 wallet custody.

    The selected current02 executable remains the Node/writer role. This one
    historical dependency is derived from the pinned predecessor, not an alias
    or a caller-supplied alternate executable.
    """
    native = runtime / 'native'
    path = native / 'current-role-selection-02.json'
    if not path.exists():
        return
    selected, _ = checked_json(path)
    need(selected.get('schema') == 'cec-dpos-b04-capacity-role-selection-v1', 'exact capacity successor required')
    predecessor, predecessor_sha = checked_json(native / 'current-role-selection.json')
    need(selected['predecessor_selection'] == {'path': str(ROOT/'native/current-role-selection.json'),
         'sha256_hex': predecessor_sha}, 'immutable current01 predecessor pin required')
    origin, origin_sha = checked_json(native / 'current-role-origin-02.json')
    need(selected['roles_origin'] == {'path': str(ROOT/'native/current-role-origin-02.json'),
         'sha256_hex': origin_sha} and origin['schema'] == SCHEMA, 'exact prior executable selection required')
    authorization, authorization_sha = checked_json(native/'pndr-local-authorization-current-01.json')
    need(predecessor['authorization'] == {'path': str(ROOT/'native/pndr-local-authorization-current-01.json'),
         'sha256_hex': authorization_sha}, 'historical wallet authorization must remain pinned')
    worker = authorization['pndr_binding']['workers']['verifier']
    role = origin['roles']['verifier']
    need({k: worker[k] for k in ('path', 'sha256_hex')} == role,
         'historical verifier must match both original custody binding and selected provenance')
    executable = Path(role['path'])
    need(executable.is_absolute() and executable.name == role['sha256_hex']
         and sha(executable) == role['sha256_hex'], 'historical verifier artifact identity required')
    files[str(executable)] = executable
    try:
        files.update(libraries(executable))
    except subprocess.CalledProcessError as error:
        need(b'not a dynamic executable' in error.stderr + error.stdout,
             'historical verifier dependency inventory failed')


def capture(command, held, captures, action_end, cleanup_end):
    process = subprocess.Popen(command, env={}, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, close_fds=True, pass_fds=tuple(held), start_new_session=True)
    mux = selectors.DefaultSelector()
    counts = {'stdout': 0, 'stderr': 0}
    started = time.monotonic_ns()
    try:
        with (captures / 'stdout').open('xb') as out, (captures / 'stderr').open('xb') as err:
            outputs = {'stdout': out, 'stderr': err}
            for name in outputs:
                pipe = getattr(process, name)
                os.set_blocking(pipe.fileno(), False)
                mux.register(pipe, selectors.EVENT_READ, name)
            action_stop_sent = False
            while mux.get_map():
                if time.monotonic_ns() >= action_end and not action_stop_sent:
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
                    need(counts[key.data] <= 4 * 1024 * 1024, 'private capture bound exceeded')
                    outputs[key.data].write(chunk)
            code = process.wait(timeout=max(0.001, (cleanup_end-time.monotonic_ns())/1e9))
            for output in outputs.values():
                output.flush()
                os.fsync(output.fileno())
        write_new(captures / 'exit.json', {'exit_code': code, 'elapsed_ns': time.monotonic_ns()-started,
                                         'deadline_overrun': time.monotonic_ns() > cleanup_end})
        return code, (captures / 'stdout').read_bytes()
    finally:
        mux.close()
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=10)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--roles', required=True, type=Path)
    parser.add_argument('--password-file', type=Path)
    parser.add_argument('--stage', choices=(*STAGES, 'recipient-readback'))
    parser.add_argument('--runtime-state', type=Path, help='exact retained runtime; never copy or regenerate it')
    parser.add_argument('--reconcile', type=Path, help='reviewed correction and exact original-state reconciliation after a failed stage')
    parser.add_argument('--seconds', type=int, default=1200)
    parser.add_argument('--check-only', action='store_true', help='pins, libraries, selectors and real self-spawn; no fixture keys/services')
    args = parser.parse_args()
    os.umask(0o077)
    if args.check_only:
        args.seconds = min(args.seconds, 300)
    need(CHECKOUT == EXPECTED, 'exact reviewed checkout required')
    need((args.check_only and args.stage is None) or (not args.check_only and args.stage is not None),
         'select preflight or one explicit durable stage')
    need(180 < args.seconds <= 1200, 'stage <=1200 seconds including >=180 seconds cleanup')
    started = time.monotonic_ns()
    original_started = started
    action_end = started + (args.seconds-180)*1_000_000_000
    cleanup_end = started + args.seconds*1_000_000_000
    selected, roles_digest = checked_json(args.roles)
    need(set(selected) == {'schema', 'roles', 'source_files_sha256'} and selected['schema'] == SCHEMA,
         'exact B04 immutable role selection required')
    need(REQUIRED <= set(selected['roles']), 'complete workers, normal caller and independent recovery helpers required')
    need(isinstance(selected['source_files_sha256'], dict) and selected['source_files_sha256'], 'actual role source provenance required')
    for name, digest in selected['source_files_sha256'].items():
        relative = Path(name)
        need(not relative.is_absolute() and '..' not in relative.parts and sha(CHECKOUT/relative) == digest,
             'selected source provenance changed; freeze an append-only compatible selection')
    if 'recipient_coordinator' in selected['roles']:
        need(args.check_only or (args.runtime_state is not None and args.stage != 'setup'),
             'recipient coordinator successor is limited to the retained B04 fixture')
        sources = {
            'scripts/dpos-b04.py', 'crates/cec-wallet/src/dpos_b04_native.rs',
            'experiments/pndr-mailbox/src/bin/s17_coordinator/w03_staged.rs',
            'experiments/pndr-mailbox/src/bin/s17_coordinator/publication.rs',
            'experiments/pndr-mailbox/src/bin/s17_coordinator/s19.rs',
        }
        need(sources <= set(selected['source_files_sha256']),
             'recipient coordinator and caller source selection required')
        need(selected['roles']['coordinator'] == selected['roles']['provider']
             == selected['roles']['current_discovery'],
             'recipient coordinator must preserve every original provider/coordinator alias')
    files = {'/inputs/b04-roles.json': args.roles}
    for role in selected['roles'].values():
        need(set(role) == {'path', 'sha256_hex'}, 'exact immutable role pin required')
        path = Path(role['path'])
        need(path.name == role['sha256_hex'] and sha(path) == role['sha256_hex'], 'immutable artifact object identity required')
        files[str(path)] = path
        try:
            files.update(libraries(path))
        except subprocess.CalledProcessError as error:
            need(b'not a dynamic executable' in error.stderr or b'not a dynamic executable' in error.stdout,
                 'ELF dependency inventory failed')
    bwrap = Path('/usr/bin/bwrap').resolve(strict=True)
    files['/usr/bin/bwrap'] = bwrap
    files.update(libraries(bwrap))
    # Protected workers pin their own ELF dependency closure at construction.
    # Match the existing B06 launcher rather than relying on host-only discovery.
    ldd, bash = Path('/usr/bin/ldd').resolve(strict=True), Path('/bin/bash').resolve(strict=True)
    need(ldd.read_bytes().startswith(b'#!/bin/bash\n'), 'reviewed ldd interpreter required')
    files['/usr/bin/ldd'], files['/bin/bash'] = ldd, bash
    files.update(libraries(bash))
    temporary = args.check_only
    original_marker = ROOT.parent / 'financial-01-controller.json'
    previous = []
    invocation = 'preflight'
    retained_provider_pins = None
    recipient_original_continuation = None
    if temporary:
        need(args.runtime_state is None and args.reconcile is None and args.password_file is None,
             'check-only accepts no fixture state or credentials')
        runtime = Path(tempfile.mkdtemp(prefix='cec-b04-preflight-', dir='/dev/shm'))
    else:
        need(args.password_file is not None, 'retained private password file required')
        password_fd = pin(args.password_file)
        try:
            m = os.fstat(password_fd)
            need(m.st_uid == os.getuid() and stat.S_IMODE(m.st_mode) == 0o600 and m.st_size == 32,
                 'exact private 32-byte retained password file required')
        finally:
            os.close(password_fd)
        files['/inputs/b04-password'] = args.password_file
        if not ROOT.parent.exists():
            ROOT.parent.mkdir(mode=0o700)
        private_dir(ROOT.parent)
        if original_marker.exists():
            original, original_digest = checked_json(original_marker)
            original_started = original['started_monotonic_ns']
            need(type(original_started) is int and 0 < original_started <= started,
                 'original case monotonic origin must remain valid')
            runtime = args.runtime_state
            need(runtime is not None and original['root'] == str(ROOT) and original['runtime'] == str(runtime),
                 'exact original retained runtime required')
            private_dir(runtime)
            identity = runtime.stat()
            need((identity.st_dev, identity.st_ino) == (original['runtime_dev'], original['runtime_ino']),
                 'original runtime identity changed')
            attempts = runtime / 'controller-captures'
            previous = sorted(attempts.iterdir())
            need(previous, 'original controller history must remain available')
            last = previous[-1]
            last_selection, last_digest = checked_json(last/'selection.json')
            last_exit, exit_digest = checked_json(last/'exit.json')
            if last_exit['exit_code'] != 0:
                readback = args.stage == 'recipient-readback'
                need(args.reconcile is not None and
                     ((not readback and args.stage == last_selection['stage']) or
                      (readback and last_selection['stage'] in ('recipient-send', 'recipient-readback'))),
                     'failed original stage requires exact reconciliation; readback is limited to failed recipient-send or the same readback')
                correction, correction_digest = checked_json(args.reconcile)
                need(correction.get('schema') == 'cec-dpos-b04-original-reconciliation-v1'
                     and correction.get('runtime') == str(runtime)
                     and correction.get('previous_selection_sha256') == last_digest
                     and correction.get('previous_exit_sha256') == exit_digest
                     and isinstance(correction.get('correction'), str) and correction['correction'].strip()
                     and correction.get('no_new_original') is True,
                     'exact same-original correction record required')
                if readback:
                    need(correction.get('readback_only') is True,
                         'recipient readback requires explicit readback-only reconciliation; no financial continuation')
                retained_provider_pins = correction.get('retained_provider_control_pins')
                if retained_provider_pins is not None:
                    paths = {
                        'control_sha256': 'native/recovery-provider-unavailable-control.json',
                        'input_sha256': 'native/recovery-input-restore-continue-0024.json',
                        'effects_sha256': 'native/recovery-completed-effects-restore-continue-0024.json',
                    }
                    need(args.stage == 'recover' and isinstance(retained_provider_pins, dict)
                         and set(retained_provider_pins) == set(paths),
                         'retained provider control pins are limited to same-stage recovery')
                    for name, relative in paths.items():
                        _, digest = checked_json(runtime / relative)
                        need(retained_provider_pins[name] == digest,
                             'reviewed retained provider control provenance changed')
            elif last_selection['stage'] == 'recipient-readback':
                need(args.stage == 'recipient-send' and args.reconcile is not None,
                     'successful readback permits only explicitly reconciled original recipient-send reentry')
                correction, correction_digest = checked_json(args.reconcile)
                need(correction.get('schema') == 'cec-dpos-b04-original-reconciliation-v1'
                     and correction.get('runtime') == str(runtime)
                     and correction.get('previous_selection_sha256') == last_digest
                     and correction.get('previous_exit_sha256') == exit_digest
                     and isinstance(correction.get('correction'), str) and correction['correction'].strip()
                     and correction.get('no_new_original') is True,
                     'exact successful-readback reconciliation and diagnosed decision required')
                recipient_original_continuation = checked_recipient_original_continuation(
                    runtime, correction.get('recipient_original_continuation'))
            else:
                need(args.reconcile is None, 'successful durable boundary needs no failure continuation')
                index = STAGES.index(last_selection['stage'])
                need(index+1 < len(STAGES) and args.stage == STAGES[index+1], 'next original durable stage only')
        else:
            need(args.stage == 'setup' and args.runtime_state is None and args.reconcile is None,
                 'one fresh setup only; no replacement fixture')
            runtime = Path(tempfile.mkdtemp(prefix='cec-b04-financial-', dir='/dev/shm'))
            identity = runtime.stat()
            write_new(original_marker, {'schema': 'cec-dpos-b04-controller-v1', 'root': str(ROOT),
                'runtime': str(runtime), 'runtime_dev': identity.st_dev, 'runtime_ino': identity.st_ino,
                'original_roles_sha256': roles_digest, 'started_monotonic_ns': started})
        invocation = f'{len(previous):04}'
        attempts = runtime/'controller-captures'
        if not attempts.exists():
            attempts.mkdir(mode=0o700)
        captures = attempts/invocation
        captures.mkdir(mode=0o700)
        write_new(captures/'selection.json', {'schema': 'cec-dpos-b04-stage-v1', 'stage': args.stage,
            'invocation': invocation, 'roles_sha256': roles_digest,
            'original_started_monotonic_ns': original_started,
            'started_monotonic_ns': started, 'action_deadline_ns': action_end,
            'cleanup_deadline_ns': cleanup_end, 'same_original': True,
            'retained_provider_control_pins': retained_provider_pins,
            'reconciliation_sha256': sha(args.reconcile) if args.reconcile else None,
            **({'recipient_original_continuation': recipient_original_continuation}
               if recipient_original_continuation is not None else {})})
    private_dir(runtime)
    identity = runtime.stat()
    need(identity.st_dev == Path('/dev/shm').stat().st_dev, 'retained private runtime must remain tmpfs')
    add_wallet_predecessor_verifier(files, runtime)
    held = []
    try:
        rows = []
        for destination, source in sorted(files.items()):
            fd = pin(source); held.append(fd); rows.append((destination, fd))
        command = [str(bwrap), '--unshare-all', '--die-with-parent', '--new-session', '--cap-drop', 'ALL',
                   '--clearenv', '--tmpfs', '/', '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp']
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
                    '--setenv', 'CEC_B04_ISOLATED', '1', '--setenv', 'CEC_S01B_ROLES', '/inputs/b04-roles.json',
                    '--setenv', 'CEC_B04_STAGE', args.stage or 'preflight',
                    '--setenv', 'CEC_B04_INVOCATION', invocation,
                    '--setenv', 'CEC_B04_ORIGINAL_STARTED_MONOTONIC_NS', str(original_started),
                    '--setenv', 'CEC_B04_ACTION_DEADLINE_NS', str(action_end),
                    '--setenv', 'CEC_B04_CLEANUP_DEADLINE_NS', str(cleanup_end)]
        if retained_provider_pins is not None:
            command += ['--setenv', 'CEC_B04_RETAINED_PROVIDER_CONTROL_PINS',
                        json.dumps(retained_provider_pins, separators=(',', ':'))]
        if recipient_original_continuation is not None:
            need(args.stage == 'recipient-send', 'original recipient decision is stage-local')
            command += ['--setenv', 'CEC_B04_RECIPIENT_ORIGINAL_CONTINUATION',
                        json.dumps(recipient_original_continuation, separators=(',', ':'))]
        if args.check_only:
            for role, selector in [('wallet_test', SELECTOR), ('normal_caller', CALLER),
                                   ('normal_caller', RECOVERED_CALLER)]:
                result = subprocess.run(command+['--', selected['roles'][role]['path'], '--list'],
                    env={}, stdin=subprocess.DEVNULL, capture_output=True, pass_fds=tuple(held),
                    timeout=min(30, max(.001, (action_end-time.monotonic_ns())/1e9)), check=True)
                need(len(result.stdout)+len(result.stderr) <= 4*1024*1024
                     and result.stdout.splitlines().count((selector+': test').encode()) == 1,
                     'exact nonzero B04 selector required in source-denied namespace')
            result = subprocess.run(command+['--', selected['roles']['wallet_test']['path'], '--exact', SELF_SPAWN,
                '--ignored', '--nocapture', '--test-threads=1'], env={}, stdin=subprocess.DEVNULL,
                capture_output=True, pass_fds=tuple(held), timeout=8, check=True)
            need(b'1 passed; 0 failed; 0 ignored' in result.stdout and b'B04_SERVICE_SELF_SPAWN_PASS' in result.stdout,
                 'source-denied self-spawn refused')
            print('PASS B04 preflight: immutable roles, ELF libraries, all three exact selectors, real source-denied self-spawn; zero fixture keys/services')
        else:
            code, output = capture(command+['--', selected['roles']['wallet_test']['path'], '--exact', SELECTOR,
                '--ignored', '--nocapture', '--test-threads=1'], held, captures, action_end, cleanup_end)
            need(code == 0 and b'1 passed; 0 failed; 0 ignored' in output
                 and f'B04_STAGE_PASS stage={args.stage}'.encode() in output,
                 f'B04 stage failed; preserve exact original runtime and private captures at {runtime}')
            print(f'PASS B04 stage={args.stage}; original runtime={runtime}; public native consensus NOT_RUN')
    finally:
        for fd in held:
            os.close(fd)
        if temporary:
            current = runtime.stat()
            need((current.st_dev, current.st_ino) == (identity.st_dev, identity.st_ino), 'owned preflight scratch identity changed')
            shutil.rmtree(runtime)


if __name__ == '__main__':
    main()
