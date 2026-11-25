#!/usr/bin/env python3
"""Fresh private CEC and Bitcoin fixture for the ordinary S09 desktop owner."""
from __future__ import annotations

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
from pathlib import Path
import re
import signal
import socket
import stat
import struct
import subprocess
import threading
import time

from swaps_s09_accounting import sats, verify_bitcoin, verify_native

# The historical driver still owns its original plans and entry points. Reuse
# its protected provisioning, signed-history readers, peer and orderly Stop.
import importlib.machinery
import importlib.util


C = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_loader('gui_s09_shared', importlib.machinery.SourceFileLoader(
    'gui_s09_shared', str(C / 'scripts/swaps-s09.py')))
shared = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shared)
base = shared.base
ROOT = base.GUI_S09_ROOT
STAGE = ROOT / 'desktop'
DESKTOP = C.parent / 'cec-tauri/scripts/s09-desktop.py'
VISIBLE_DRIVER = DESKTOP.with_name('s09_visible_swaps.py')
base.ROOT = shared.ROOT = ROOT
need, read, save, exact, sha, private_dir = shared.need, shared.read, shared.save, shared.exact, shared.sha, shared.private_dir
HEX = re.compile(r'[a-f0-9]{64}')
COMMAND = re.compile(r'[a-f0-9]{32}')
STOCK_NATIVE_SUBMIT_ATTEMPTS = 3
RETAINED_ROLE_SOURCES = (
    'crates/cec-wallet/src/interactive_authority.rs',
    'crates/cec-wallet/src/native_swap_actions.rs',
    'crates/cec-wallet/src/pndr_owner_backend.rs',
    'crates/cec-wallet/src/pndr_owner_runtime.rs',
    'crates/cec-wallet/src/pndr_owner_services.rs',
    'crates/cec-wallet/src/runtime_actor.rs',
    'crates/cec-wallet/src/swap_owner_bitcoin.rs',
)


def pin(path):
    return dict(path=str(path), sha256_hex=sha(path))


def private(path, maximum=512 << 10):
    """Read only the current user's closed, bounded regular marker."""
    info = path.lstat()
    need(path.resolve(strict=True) == path and stat.S_ISREG(info.st_mode)
         and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
         and info.st_uid == os.geteuid() and info.st_size <= maximum,
         'GUI_S09_PRIVATE_RECORD')
    return info


def binary(path, digest):
    info = path.lstat()
    need(path.is_absolute() and path.resolve(strict=True) == path
         and stat.S_ISREG(info.st_mode) and os.access(path, os.X_OK)
         and HEX.fullmatch(digest) and sha(path) == digest, 'GUI_S09_SELECTED_EXECUTABLE')
    return info.st_dev, info.st_ino


class DesktopJourney(shared.Journey):
    def __init__(self, args, *, restored=False):
        if not restored:
            super().__init__()
        self.args = args
        self.quote_process = self.desktop_process = None
        self.quote_mode = 'available'
        self.quote_transitions = set()
        self.validator_listener = self.validator_socket = None
        self.validator_readiness_pid = None
        self.validator_readiness_replies = []
        self.current_claim_direction = None
        self.history_lock = threading.RLock()
        self.history_stop = threading.Event()
        self.history_thread = self.history_error = None

    def history(self, through):
        with self.history_lock:
            return super().history(through)

    def start_recovery_history(self, through):
        with self.history_lock:
            previous = self.history_server
            if previous is not None and previous.poll() is None and getattr(self, 'history_through', 0) < through:
                # Keep concurrent liveness checks from mistaking an orderly
                # signed history rotation for an unplanned service failure.
                self.history_server = None
                self.capture.stop_one(previous)
            return super().start_recovery_history(through)

    def progressive_readiness(self):
        for height in (1, 5, 10):
            self.history(height + 1)
            capture = self.capture.call(f'gui-s09-signed-gate-{height}', [
                self.run.binary('generator'), '__replay', ROOT / 'native', ROOT / 'history', str(height),
            ], timeout=120)
            verified = read(capture / 'stdout')
            need(verified['status'] == 'VERIFIED_SIGNED_FULL_REPLAY' and verified['height'] == height
                 and verified['signed_state_checkpoint']['signed_follow_on_height'] == height + 1,
                 'GUI_S09_AUTHENTICATED_PROGRESSIVE_CUT')
            save(ROOT / f'signed-readiness-{height}.json', dict(status='PASS', height=height,
                successor=height + 1, replay_sha256_hex=sha(capture / 'stdout')))
        self.start_recovery_history(11)

    def advance_history(self):
        # Only export new, signed history. The desktop independently verifies
        # this source each time it refreshes its selected owner.
        try:
            next_export = time.monotonic()
            while not self.history_stop.wait(.25):
                self.controls()
                if time.monotonic() >= next_export:
                    with self.history_lock:
                        through = self.height() - 1
                        if through >= getattr(self, 'history_through', 0) + 2:
                            self.history(through)
                            self.start_recovery_history(through)
                    next_export = time.monotonic() + 12
        except BaseException as problem:
            self.history_error = problem

    def bootstrap_terms(self, setup):
        self.step('native-context')
        identities = {}
        for n, name in ((2, 'carol'), (1, 'bob')):
            self.open_resident(n)
            label = name + '-identity'
            identities[name] = self.offer(n, label, dict(operation='identity',
                command_id=self.command_id(label)))['identity_hex']
        need(identities['bob'] != identities['carol'], 'GUI_S09_INDEPENDENT_OFFER_IDENTITIES')
        context = read(ROOT / 'native-context.json')
        now = int(time.time())
        expires = now + 18000
        advertisement = dict(format='CEC-NAM-SWAP-ADVERTISEMENT-v2', offer_id=list(os.urandom(32)),
            issuer=list(bytes.fromhex(identities['carol'])), context=context, native_asset=[0] * 32,
            external=dict(family='bitcoin', genesis=list(bytes.fromhex(setup['genesis'])[::-1]),
                          protocol='p2wsh-sha256-timestamp-cltv-v1'), issuer_role='native-contributor',
            native_atoms='40', external_atoms='1000000', expires_at=expires)
        published = self.offer(2, 'publish', dict(operation='publish', command_id=self.command_id('publish'),
            advertisement_b64=base64.b64encode(base.encoded(advertisement)).decode()))
        self.resident(2, 'market-ad', 'export_public', original_label='publish')
        self.close_resident(1, 'bob-selection-stop')
        self.close_resident(2, 'carol-selection-stop')
        timing = dict(quote_expiry=expires, last_new_exposure=expires + 300,
            native_refund=now + 32400, external_refund=now + 24000, native_clock_lag=300,
            external_clock_lag=300, clock_uncertainty=2, max_observation_age=300,
            external_resolution=60, secret_observation=120, native_claim=2700,
            native_recovery=900, external_claim=900, safety_margin=600)
        exact(ROOT / 'requests/terms.json', base.encoded(dict(asset_hex=shared.CEC, principal_atoms=40, fee=1,
            external_atoms='1000000', external_fee_ceiling='10000', timing=timing,
            native_identity_hex=identities['carol'], external_identity_hex=identities['bob'])))
        self.step('trade-requests')
        selected = read(ROOT / 'trade.json')
        self.open_resident(2, money=True)
        self.open_resident(1, money=True)
        proposal = self.offer(2, 'propose', dict(operation='propose', command_id=self.command_id('propose'),
            advertisement_b64=published['advertisement_b64'], request_id_hex=os.urandom(32).hex(),
            terms_b64=selected['terms_b64'], role='native-contributor'))
        # Bilateral negotiation inserts the offer origin into Bob's protected
        # store. The desktop must still review and approve his own Terms.
        acceptance = self.offer(1, 'accept', dict(operation='accept', command_id=self.command_id('accept'),
            proposal_b64=proposal['proposal_b64'], terms_b64=selected['terms_b64'], role='external-contributor'))
        final = self.offer(2, 'finalize', dict(operation='finalize', command_id=self.command_id('finalize'),
            acceptance_b64=acceptance['acceptance_b64']))
        need(final['signed_terms_b64'] == acceptance['signed_terms_b64'], 'GUI_S09_BILATERAL_ORIGINAL')
        save(ROOT / 'w21-s09-accepted-quote.json', dict(schema='cec-wallet-w21-s09-accepted-quote-v1',
            acceptance_b64=acceptance['acceptance_b64']))
        expected = read(ROOT / 'requests/expected-carol.json')
        carol = self.swap(2, 'approve-carol', dict(op='approve',
            agreement_b64=final['signed_terms_b64'], **expected))['approval_id_hex']
        save(ROOT / 'negotiation.json', dict(schema='cec-wallet-gui-s09-negotiation-v1', identities=identities,
            terms_digest=selected['terms_digest'], offer_id_hex=published['offer_id_hex'],
            peer_approval_id_hex=carol, desktop_terms_approval_performed=False))
        return carol

    def start_desktop(self, setup):
        quote = self.args.quote_fixture
        need(binary(quote, self.args.quote_fixture_sha256) == self.args.quote_image,
             'GUI_S09_QUOTE_FIXTURE_IMAGE_CHANGED')
        self.step('gui-desktop-inputs')
        selection = read(STAGE / 'native-selection.json')
        btc = selection.pop('btc_route')
        funding = STAGE / 'bitcoin-fund.json'
        save(funding, dict(kind='Fund', inputs=[setup['coins']['bob_funding']],
                           change_script=setup['actors']['bob']['script'], fee_sats=setup['fee_satoshis']['Fund']))
        quote_proc, quote_capture = self.capture.spawn('gui-s09-quote-source', [self.args.quote_fixture, STAGE,
            STAGE / 'btc-external-terms.json', STAGE / 'btc-external-acceptance.json',
            ROOT / 's09-external-accounts.json', self.args.host_netns], stdin=subprocess.PIPE)
        self.quote_process, self.quote_capture = quote_proc, quote_capture
        self.until(lambda: self.file_or_running(STAGE / 'quote-material.json', quote_proc), bool,
                   'GUI_S09_QUALIFIED_QUOTE_SOURCE_READY', seconds=60)
        selected = self.marker('quote-material.json')
        executable = Path(f'/proc/{quote_proc.pid}/exe').stat()
        need((executable.st_dev, executable.st_ino) == self.args.quote_image, 'GUI_S09_ACTUAL_QUOTE_SOURCE')
        save(quote_capture / 'image.json', pin(self.args.quote_fixture))
        selection.update(schema='cec-wallet-gui-s09-swap-fixture-v1', root=str(ROOT),
            host_network_namespace=self.args.host_netns, bitcoin_fund=pin(funding),
            native_claim_fee='1', native_refund_fee='1',
            quote_routes=[btc, *selected['quote_routes']], quote_source=selected['quote_source'])
        if self.args.retained_claim_candidate_observation:
            self.open_validator_readiness()
            selection['validator_readiness'] = dict(controller_pid=os.getpid(),
                                                    deadline_monotonic_ns=self.capture.deadline_ns)
        exact(STAGE / 'selection.json', base.encoded(selection))
        exact(STAGE / 'desktop-artifacts.json', base.encoded(dict(app=pin(self.args.desktop_app))))
        desktop_env = {**os.environ, 'CEC_S09_FIXTURE_ROOT': str(ROOT),
            'CEC_S09_FIXTURE_SELECTION': str(STAGE / 'selection.json'),
            'CEC_S09_FIXTURE_SELECTION_SHA256': sha(STAGE / 'selection.json')}
        if self.args.retained_desktop_terms:
            desktop_env.update(CEC_S09_RETAINED_TERMS_RECEIPT=str(self.args.retained_desktop_terms),
                CEC_S09_RETAINED_TERMS_RECEIPT_SHA256=sha(self.args.retained_desktop_terms),
                CEC_S09_RETAINED_TERMS_APP_SHA256=self.args.retained_desktop_app['sha256_hex'],
                CEC_S09_RETAINED_TERMS_APP_RECEIPT=str(self.args.retained_desktop_app_receipt),
                CEC_S09_RETAINED_TERMS_APP_RECEIPT_SHA256=sha(self.args.retained_desktop_app_receipt))
        if self.args.retained_desktop_funding:
            desktop_env.update(CEC_S09_RETAINED_BITCOIN_FUND_RECEIPT=str(self.args.retained_desktop_funding),
                CEC_S09_RETAINED_BITCOIN_FUND_RECEIPT_SHA256=sha(self.args.retained_desktop_funding),
                CEC_S09_RETAINED_ESCROW_RECEIPT=str(self.args.retained_peer_fund),
                CEC_S09_RETAINED_ESCROW_RECEIPT_SHA256=sha(self.args.retained_peer_fund))
        if self.args.retained_desktop_claim:
            peer = self.args.retained_desktop_claim.parent.parent / 'peer-btc-claim.json'
            desktop_env.update(CEC_S09_RETAINED_CLAIM_RECEIPT=str(self.args.retained_desktop_claim),
                CEC_S09_RETAINED_CLAIM_RECEIPT_SHA256=sha(self.args.retained_desktop_claim),
                CEC_S09_RETAINED_PEER_BITCOIN_CLAIM=str(peer),
                CEC_S09_RETAINED_PEER_BITCOIN_CLAIM_SHA256=sha(peer))
        if self.args.retained_claim_observation:
            observed = self.args.retained_claim_observation
            terminal = observed.with_name('driver-result.json')
            app = self.args.retained_desktop_claim_app_receipt
            desktop_env.update(CEC_S09_RETAINED_CLAIM_OBSERVATION=str(observed),
                CEC_S09_RETAINED_CLAIM_OBSERVATION_SHA256=sha(observed),
                CEC_S09_RETAINED_CLAIM_TERMINAL=str(terminal),
                CEC_S09_RETAINED_CLAIM_TERMINAL_SHA256=sha(terminal),
                CEC_S09_RETAINED_CLAIM_APP_RECEIPT=str(app),
                CEC_S09_RETAINED_CLAIM_APP_RECEIPT_SHA256=sha(app),
                CEC_S09_RETAINED_CLAIM_APP_SHA256=self.args.original_claim_app['sha256_hex'])
        if self.args.retained_claim_continuation:
            receipt = self.args.retained_claim_continuation
            desktop_env.update(CEC_S09_RETAINED_CLAIM_CONTINUATION=str(receipt),
                CEC_S09_RETAINED_CLAIM_CONTINUATION_SHA256=sha(receipt))
        if self.args.retained_claim_candidate_observation:
            observed = self.args.retained_claim_candidate_observation
            terminal = observed.with_name('driver-result.json')
            proof = self.args.retained_claim_continuation.with_name('webdriver.log')
            prior_app = self.args.retained_claim_candidate_app_receipt
            desktop_env.update(CEC_S09_RETAINED_CLAIM_CANDIDATE_OBSERVATION=str(observed),
                CEC_S09_RETAINED_CLAIM_CANDIDATE_OBSERVATION_SHA256=sha(observed),
                CEC_S09_RETAINED_CLAIM_CANDIDATE_TERMINAL=str(terminal),
                CEC_S09_RETAINED_CLAIM_CANDIDATE_TERMINAL_SHA256=sha(terminal),
                CEC_S09_RETAINED_CLAIM_CANDIDATE_APP_RECEIPT=str(prior_app),
                CEC_S09_RETAINED_CLAIM_CANDIDATE_APP_RECEIPT_SHA256=sha(prior_app),
                CEC_S09_RETAINED_CLAIM_CANDIDATE_APP_SHA256=self.args.original_candidate_app['sha256_hex'],
                CEC_S09_RETAINED_CLAIM_PROOF_LOG=str(proof),
                CEC_S09_RETAINED_CLAIM_PROOF_LOG_SHA256=sha(proof))
        suffix = f'-{self.args.resume_id}' if self.args.resume_id else ''
        binding = read(ROOT / f'run-selection{suffix}.json')
        need(binding['desktop_driver'] == pin(DESKTOP) and binding['desktop_visible_driver'] == pin(VISIBLE_DRIVER),
             'GUI_S09_ACTUAL_DESKTOP_DRIVER_BYTES_UNCHANGED')
        self.desktop_process, _ = self.capture.spawn('gui-s09-desktop', ['/usr/bin/python3', '-B', DESKTOP], desktop_env)
        self.history_thread = threading.Thread(target=self.advance_history, name='signed-history', daemon=False)
        self.history_thread.start()

    @staticmethod
    def file_or_running(path, process):
        if path.is_file():
            return True
        need(process.poll() is None, 'GUI_S09_OWNED_HELPER_TERMINAL')
        return False

    @staticmethod
    def marker(name):
        path = STAGE / name
        private(path)
        return read(path)

    def controls(self):
        for mode in ('unavailable', 'available'):
            request = STAGE / f'quote-{mode}.request'
            if request.is_file() and mode not in self.quote_transitions:
                need(private(request, 0).st_size == 0, 'GUI_S09_QUOTE_CONTROL')
                need(mode != self.quote_mode, 'GUI_S09_QUOTE_MODE_TRANSITION')
                self.quote_process.stdin.write((mode + '\n').encode())
                self.quote_process.stdin.flush()
                self.until(lambda: ('\n' + mode + '\n') in (self.quote_capture / 'stdout').read_text(), bool,
                           'GUI_S09_QUOTE_CONTROL_ACK', seconds=15)
                self.quote_mode = mode
                self.quote_transitions.add(mode)
                exact(STAGE / f'quote-{mode}.ready', b'')

    def wait_desktop(self, name, *, settled_bitcoin_clock=False):
        path = STAGE / name
        next_clock_sample = time.monotonic()
        clock_refreshes = 0
        while time.monotonic_ns() < self.capture.deadline_ns:
            if self.history_error is not None:
                raise self.history_error
            if self.file_or_running(path, self.desktop_process):
                return self.marker(name)
            if name == 'claim-candidate.json' and self.validator_listener is not None:
                self.serve_validator_readiness()
            if settled_bitcoin_clock and time.monotonic() >= next_clock_sample:
                tip = self.core.rpc('getbestblockhash')
                header = self.core.rpc('getblockheader', [tip, 'true'])
                if int(time.time()) - header['mediantime'] >= 225:
                    clock_refreshes += 1
                    self.refresh_settled_bitcoin_clock(f'candidate-cec-wait-{clock_refreshes}')
                next_clock_sample = time.monotonic() + 20
            time.sleep(.25)
        raise RuntimeError('GUI_S09_SIGNED_FIXTURE_DEADLINE')

    def own_process_cleanup(self):
        self.history_stop.set()
        if self.history_thread is not None:
            self.history_thread.join()
        if self.quote_process is not None and self.quote_process.stdin is not None:
            self.quote_process.stdin.close()
        if self.desktop_process is not None and self.desktop_process.poll() is None:
            # The owned desktop wrapper forwards TERM and joins its App/X/relay.
            self.capture.stop_one(self.desktop_process)
        self.close_validator_readiness()

    def open_validator_readiness(self):
        path = STAGE / 'validator-readiness.sock'
        need(not os.path.lexists(path), 'GUI_S09_VERSIONED_PRIVATE_VALIDATOR_READINESS_SOCKET')
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.validator_listener = listener
        listener.bind(str(path))
        path.chmod(0o600)
        info = path.lstat()
        self.validator_socket = (info.st_dev, info.st_ino)
        listener.listen(1)
        listener.setblocking(False)

    def close_validator_readiness(self):
        if self.validator_listener is not None:
            self.validator_listener.close()
            self.validator_listener = None
        if self.validator_socket is not None:
            path = STAGE / 'validator-readiness.sock'
            info = path.lstat()
            need(stat.S_ISSOCK(info.st_mode) and (info.st_dev, info.st_ino) == self.validator_socket,
                 'GUI_S09_REMOVE_ONLY_OWNED_VALIDATOR_READINESS_SOCKET')
            path.unlink()
            self.validator_socket = None

    def serve_validator_readiness(self):
        try:
            connection, _ = self.validator_listener.accept()
        except BlockingIOError:
            return
        with connection:
            started = time.monotonic_ns()
            try:
                peer_pid = self.validator_readiness_peer(connection)
            except (OSError, RuntimeError, KeyError, ValueError):
                save(ROOT / f'validator-readiness-peer-refused-{started}.json', dict(status='REFUSED'))
                return
            try:
                validators = self.current_validator_readiness()
                need(self.desktop_process.poll() is None and time.monotonic_ns() < self.capture.deadline_ns,
                     'GUI_S09_READY_ACTIVE_ORIGINAL_PARENT')
                ordinal = len(self.validator_readiness_replies) + 1
                receipt = ROOT / f'validator-readiness-{self.args.resume_id}-{ordinal:02}.json'
                save(receipt, dict(status='PASS',
                    peer_pid=peer_pid, selection=pin(STAGE / 'selection.json'),
                    direction=pin(STAGE / 'claim-recovery-direction.json'), validators=validators,
                    authenticated_window_elapsed_ms=(time.monotonic_ns() - started) // 10**6))
                connection.sendall(b'S09OK001')
                self.validator_readiness_pid = peer_pid
                self.validator_readiness_replies.append(pin(receipt))
                if ordinal == STOCK_NATIVE_SUBMIT_ATTEMPTS:
                    self.close_validator_readiness()
            except BaseException as error:
                save(ROOT / f'validator-readiness-{self.args.resume_id}-refused-{started}.json',
                     dict(status='REFUSED', reason=type(error).__name__, elapsed_ms=(time.monotonic_ns() - started) // 10**6))
                raise

    def validator_readiness_peer(self, connection):
        size = struct.calcsize('3i')
        peer, uid, _ = struct.unpack('3i', connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, size))
        need(peer > 0 and uid == os.geteuid()
             and len(self.validator_readiness_replies) < STOCK_NATIVE_SUBMIT_ATTEMPTS
             and self.validator_readiness_pid in (None, peer)
             and self.current_claim_direction is not None
             and self.current_claim_direction['action'] == 'continue_candidate'
             and self.current_claim_direction['candidate_transaction_id_hex'] == self.args.original_claim_candidate
             and self.marker('claim-recovery-direction.json') == self.current_claim_direction,
             'GUI_S09_READINESS_ONE_CURRENT_APPROVED_CANDIDATE')
        proc = Path('/proc') / str(peer)
        image = (proc / 'exe').stat()
        need((image.st_dev, image.st_ino) == self.args.desktop_image,
             'GUI_S09_READINESS_EXACT_ACTUAL_DESKTOP_IMAGE')
        stat_text = (proc / 'stat').read_text()
        started = int(stat_text[stat_text.rfind(')') + 2:].split()[19])
        evidence = STAGE / 'webview-journey/journey.json'
        private(evidence, 4 << 20)
        record = read(evidence)
        actions = record['actions']
        need(len(actions) == 1 and actions[0]['action'] == 'reconcile' and actions[0]['approval_clicked'] is True
             and actions[0]['process']['pid'] == peer and actions[0]['process']['start_ticks'] == started,
             'GUI_S09_READINESS_EXACT_ORDINARY_RECONCILE_SCOPE')
        connection.settimeout(2)
        with connection.makefile('rb') as frame:
            need(frame.read(8) == b'S09RDY01' and frame.read(1) == b'',
                 'GUI_S09_READINESS_FIXED_ONE_USE_REQUEST')
        return peer

    def current_validator_readiness(self):
        deadline = self.capture.deadline_ns
        while time.monotonic_ns() < deadline:
            with self.ready_lock:
                self.financial_ready(deadline / 10**9)
                rows = self.candidate_validator_status(f'handoff-{time.monotonic_ns()}')
            if all(row['status'] is not None and row['status']['consensus_ready'] is True
                   and row['status']['financial_ready'] is True and row['status']['sealed'] is False
                   and row['status']['pending_transition_id_hex'] is None for row in rows):
                effective = {row['status']['effective_authority_hex'] for row in rows}
                financial = {row['status']['financial_authority_hex'] for row in rows}
                if len(rows) == 4 and effective == financial and len(effective) == 1 and None not in effective:
                    return rows
        raise RuntimeError('GUI_S09_ORIGINAL_SIGNED_VALIDATOR_READINESS_EXPIRED')

    def execute(self):
        self.enroll_parent()
        observed = read(ROOT / 'offline-validation.json')
        need(observed['status'] == 'PASS' and observed['actual_epoch_blocks'] == 5
             and observed['block_interval_ms'] == 12000, 'GUI_S09_AUTHENTICATED_OFFLINE_PROFILE')
        success = False
        self.clock()
        try:
            self.timed('native_start', lambda: self.lifecycle('gui-s09-native-start', 'start',
                deadline_ns=self.capture.deadline_ns))
            self.timed('signed_progressive_readiness', self.progressive_readiness)
            self.timed('fresh_protected_owners', lambda: self.step('create', 1))
            self.step('external-enrollment', 1)
            bitcoin = shared.module('gui_s09_bitcoin', C / 'scripts/cec-swap-btc-s09-local.py')
            with bitcoin.LocalCore(ROOT) as self.core:
                setup = self.timed('fresh_regtest_setup', self.core.preflight)
                self.step('service-bootstrap', 1)
                self.timed('provider_ready', self.start_providers)
                self.step('protect', 1)
                self.step('contacts', 1)
                initial = self.snapshot('original')
                need([int(row['balances'].get(shared.CEC, 0)) for row in initial] == [1000, 0, 70]
                     and initial[1]['notes'] == [] and all(row['payment_count'] == 0 for row in initial),
                     'GUI_S09_AUTHENTICATED_INITIAL_INPUTS')
                self.select_desktop_artifact()
                carol_approval = self.timed('native_setup_only_offer_negotiation', lambda: self.bootstrap_terms(setup))
                bootstrap = self.timed('separate_cec_fee_bootstrap', lambda: self.transfer(2, 'bootstrap', 1, 2))
                self.included(bootstrap['transaction'])
                self.intake(1, 'bootstrap-bob', bootstrap['transaction'])
                self.intake(2, 'bootstrap-carol', bootstrap['transaction'])
                self.close_resident(1, 'desktop-exclusive-owner-handoff')
                self.close_resident(2, 'peer-bootstrap-stop')
                self.snapshot('bootstrap', (2, 1))
                self.step('bootstrap-inputs')
                self.drive_trade(setup, initial, bootstrap, carol_approval)
                success = True
        finally:
            try:
                self.own_process_cleanup()
            finally:
                self.shutdown(success)
        self.record_completion()

    def drive_trade(self, setup, initial, bootstrap, carol_approval):
        private_dir(STAGE)
        self.timed('desktop_start', lambda: self.start_desktop(setup))
        desktop_terms = self.wait_desktop('terms-approved.json')
        negotiated = read(ROOT / 'negotiation.json')
        need(desktop_terms['terms_digest_hex'] == negotiated['terms_digest']
             and desktop_terms['offer_id_hex'] == negotiated['offer_id_hex']
             and HEX.fullmatch(desktop_terms['approval_id_hex'])
             and desktop_terms['approval_id_hex'] == carol_approval,
             'GUI_S09_EXACT_DESKTOP_TERMS_APPROVAL_BEFORE_PEER_FUND')
        if self.args.retained_desktop_terms:
            need(desktop_terms['approval_id_hex'] == self.args.retained_desktop_approval,
                 'GUI_S09_NO_REAPPROVAL_OF_RETAINED_DESKTOP_TERMS')
        if self.args.retained_peer_fund:
            funding = self.reopen_peer_fund()
        else:
            self.open_resident(2, money=True)
            self.core.refresh(self.capture.deadline_ns)
            funding = self.timed('peer_cec_fund', lambda: self.swap(2, 'native-fund', dict(op='fund',
                command_id=self.command_id('native-fund'), approval_id_hex=carol_approval,
                claimant_root_hex=self.root_id(1), fee=1), financial=True))
        trade = funding['trade_id_hex']
        if self.args.retained_desktop_funding:
            transaction = funding['transaction_id_hex']
            ready = read(self.args.retained_peer_fund)
            need(transaction == ready['transaction_id_hex'] and self.included(transaction) == ready['height'],
                 'GUI_S09_NO_REIMPORT_OF_ORIGINAL_CANONICAL_ESCROW')
            self.export_cut(ready['height'])
        else:
            self.publish_peer_fund(trade, funding['transaction_id_hex'])
        self.timed('desktop_btc_fund_and_peer_btc_claim', lambda: self.settle_bitcoin(setup, trade))
        claim = self.timed('desktop_cec_claim_cold_original', self.desktop_claim)
        desktop = self.wait_desktop('driver-result.json')
        need(self.desktop_process.wait() == 0 and desktop['status'] == 'PASS', 'GUI_S09_ORDINARY_DESKTOP_EXIT')
        claim_tx = claim['transaction_id_hex']
        command = claim.get('command_id_hex')
        self.history_stop.set()
        self.history_thread.join()
        self.timed('independent_accounting', lambda: self.account(setup, initial, bootstrap, funding,
                                                                  command, claim_tx))

    def reopen_peer_fund(self):
        self.open_resident(2)
        row = self.resident(2, f'gui-retained-fund-query-{self.args.resume_id}', 'query',
                            original_label='native-fund')
        response = row['response']
        actual = response['swap']
        prior, command = self.args.original_peer_fund, self.args.original_peer_fund_command
        need(response['status'] == 'observed' and response['command_id'] == command
             and row['command_request_sha256'] == prior['request_sha256_hex']
             and all(actual.get(key) == prior[key] for key in (
                 'transaction_id_hex', 'trade_id_hex', 'native_command_hex', 'request_sha256_hex'))
             and actual['original']['action'] == 'fund' and actual['original']['proof_dispatched'] is True,
             'GUI_S09_COLD_PEER_QUERY_SAME_ORIGINAL_FUND')
        save(ROOT / f'retained-fund-query-{self.args.resume_id}.json', dict(
            status='PASS', command_id=command, original=actual, continuation_dispatched=False))
        return dict(command_id=command, **actual)

    def publish_peer_fund(self, trade, transaction):
        height = self.included(transaction)
        handoff = base.encoded(dict(funding_transaction_hex=transaction,
            funder_root_hex=self.root_id(2), frame_b64=''))
        readiness = base.encoded(dict(transaction_id_hex=transaction, height=height, successor=height + 1))
        scope = 'before-desktop-bitcoin-fund'
        if self.args.retained_peer_fund:
            old = self.args.retained_peer_fund.parent
            need((old / 'escrow-ready.json').read_bytes() == readiness
                 and (old / 'escrow-handoff.json').read_bytes() == handoff,
                 'GUI_S09_ORIGINAL_CANONICAL_ESCROW_HANDOFF_BYTES')
            scope += f'-{self.args.resume_id}'
        else:
            self.intake(2, 'native-fund-carol', require_selected_cut=True)
            early_refund = self.resident(2, 'gui-peer-premature-native-refund', 'swap', approve=False,
                operation=dict(op='refund', command_id=self.command_id('gui-peer-premature-native-refund'),
                               trade_id_hex=trade, fee=1))
            need(early_refund['status'] == 'PASS' and early_refund['trade_id_hex'] == trade
                 and not early_refund['retained'] and not early_refund['dispatched'],
                 'GUI_S09_FUNDED_PEER_REFUND_MATURITY_REFUSAL')
            save(ROOT / 'peer-premature-refund.json', early_refund)
        self.export_cut(height)
        self.refresh_bitcoin_clock(scope)
        exact(STAGE / 'escrow-handoff.json', handoff)
        exact(STAGE / 'escrow-ready.json', readiness)

    def record_completion(self):
        cleanup = read(self.cleanup_result_path)
        need(cleanup['success'] and not cleanup['owner_stop_errors'], 'GUI_S09_ORDERLY_OWNED_CLEANUP')
        stage = self.args.physical_stage if self.args.resume_id else STAGE
        save(ROOT / 'journey-result.json', dict(status='PASS', scope='one independently accounted ordinary desktop swap',
            selection=pin(stage / 'selection.json'), native_accounting=pin(ROOT / 'native-accounting.json'),
            bitcoin_accounting=pin(ROOT / 'bitcoin-accounting.json'), cleanup=pin(self.cleanup_result_path)))

    def select_desktop_artifact(self):
        evidence = None
        suffix = f'-{self.args.resume_id}' if self.args.resume_id else ''
        if self.args.desktop_app_receipt is not None:
            receipt = self.args.desktop_app_receipt
            while time.monotonic_ns() < self.capture.deadline_ns:
                need(self.clock_error is None, 'GUI_S09_SIGNED_CLOCK_WHILE_WAITING_FOR_ARTIFACT')
                if receipt.is_file():
                    private(receipt, 16 * 1024)
                    build = read(receipt)
                    selected = build['app']
                    self.args.desktop_app = Path(selected['path'])
                    self.args.desktop_app_sha256 = selected['sha256_hex']
                    inputs = build['build_input_seal']
                    seal = Path(inputs['path'])
                    private(seal, 4 << 20)
                    need(sha(seal) == inputs['sha256_hex'], 'GUI_S09_EXACT_SELECTED_APP_BUILD_SEAL')
                    evidence = dict(build_receipt=pin(receipt), app=selected, build_input_seal=inputs,
                                    run_selection=pin(ROOT / f'run-selection{suffix}.json'))
                    break
                time.sleep(.5)
            else:
                raise RuntimeError('GUI_S09_ADMITTED_NATIVE_CLOCK_EXPIRED_WAITING_FOR_APP')
        self.args.desktop_image = binary(self.args.desktop_app, self.args.desktop_app_sha256)
        if self.args.retained_desktop_terms and not self.args.retained_peer_fund:
            need(self.args.desktop_app_sha256 == self.args.retained_desktop_app['sha256_hex'],
                 'GUI_S09_RETAINED_TERMS_EXACT_ORDINARY_EXECUTABLE')
        if self.args.retained_desktop_funding and not self.args.retained_claim_observation:
            need(self.args.desktop_app_sha256 == read(self.args.retained_desktop_funding)['executable_sha256'],
                 'GUI_S09_RETAINED_BTC_FUND_EXACT_ORDINARY_EXECUTABLE')
        if self.args.retained_desktop_claim and not self.args.retained_claim_observation:
            need(self.args.desktop_app_sha256 == read(self.args.retained_desktop_claim)['executable_sha256'],
                 'GUI_S09_RETAINED_CEC_CLAIM_EXACT_ORDINARY_EXECUTABLE')
        if self.args.retained_claim_observation:
            need(evidence is not None and self.args.desktop_app_sha256 != self.args.original_claim_app['sha256_hex'],
                 'GUI_S09_CURRENT_INDEPENDENTLY_SELECTED_CLAIM_SUCCESSOR')
        if self.args.retained_claim_continuation and not self.args.retained_claim_candidate_observation:
            need(self.args.desktop_app_sha256
                 == read(self.args.retained_claim_continuation)['executable_sha256'],
                 'GUI_S09_READ_ONLY_REOPEN_SAME_ACTUAL_PROOF_IMAGE')
        if self.args.retained_claim_candidate_observation:
            need(evidence is not None and self.args.desktop_app_sha256 != self.args.original_candidate_app['sha256_hex'],
                 'GUI_S09_EXACT_NEW_DESKTOP_WITH_INSTALLED_VALIDATOR_READINESS')
        if evidence is not None:
            exact(ROOT / f'selected-desktop-build{suffix}.json', base.encoded(evidence))
        name = (f'selected-desktop-executable-{self.args.resume_id}.json'
                if self.args.resume_id else 'selected-desktop-executable.json')
        exact(ROOT / name, base.encoded(pin(self.args.desktop_app)))

    def desktop_claim(self):
        claim = self.wait_desktop('claim-original.json')
        command = claim['command_id_hex']
        need(isinstance(command, str) and COMMAND.fullmatch(command), 'GUI_S09_EXACT_COLD_CLAIM_ID')
        if not claim.get('transaction_id_hex'):
            claim = self.wait_desktop('claim-candidate.json')
            need(claim['command_id_hex'] == command, 'GUI_S09_EXACT_COLD_CLAIM_ID')
        txid = claim['transaction_id_hex']
        need(isinstance(txid, str) and HEX.fullmatch(txid), 'GUI_S09_EXACT_COLD_CLAIM_TRANSACTION')
        height = self.included(txid)
        self.export_cut(height)
        exact(STAGE / 'claim-included.json', base.encoded(dict(transaction_id_hex=txid,
            command_id_hex=command, height=height, successor=height + 1)))
        return claim

    def observe_original_claim(self, setup):
        self.timed('settled_bitcoin_core_clock_for_observation', self.refresh_settled_bitcoin_clock)
        self.timed('desktop_cold_claim_observation_start', lambda: self.start_desktop(setup))
        observed = self.wait_desktop('claim-original.json')
        original = self.args.original_desktop_claim
        need(all(observed.get(key) == original[key] for key in (
                 'command_id_hex', 'request_hash_hex', 'native_command_hex', 'trade_id_hex'))
             and isinstance(observed.get('original_stage'), str)
             and isinstance(observed.get('can_reconcile'), bool)
             and observed.get('observed_native_command_hex') == original['native_command_hex']
             and observed.get('no_new_approval') is True
             and (observed.get('transaction_id_hex') is None or HEX.fullmatch(observed['transaction_id_hex'])),
             'GUI_S09_COLD_ACTUAL_EXACT_CEC_CLAIM_ORIGINAL')
        save(ROOT / f'retained-claim-query-{self.args.resume_id}.json',
             dict(status='PASS', observation=observed, source_receipt=pin(self.args.retained_desktop_claim)))
        return observed

    def finish_cold_claim(self, setup):
        retained_candidate = self.args.retained_claim_candidate_observation
        if retained_candidate:
            self.candidate_validator_status('startup')
            self.timed('independent_retained_candidate_capture', self.capture_original_candidate)
        observed = self.observe_original_claim(setup)
        original = self.args.original_desktop_claim
        if self.args.retained_claim_continuation and not retained_candidate:
            terminal = self.wait_desktop('driver-result.json')
            need(terminal['status'] == 'OBSERVED' and self.desktop_process.wait() == 0,
                 'GUI_S09_RETAINED_PROOF_QUERY_ONLY_DESKTOP_EXIT')
            return False
        eligible = (candidate_continue_available(observed, self.args.original_claim_candidate)
                    if retained_candidate else first_proof_available(observed))
        if not self.args.retained_claim_observation or not eligible:
            if self.args.retained_claim_observation:
                exact(STAGE / 'claim-recovery-direction.json', base.encoded(dict(action='close',
                    command_id_hex=original['command_id_hex'], request_hash_hex=original['request_hash_hex'])))
            terminal = self.wait_desktop('driver-result.json')
            need(terminal['status'] == 'OBSERVED' and self.desktop_process.wait() == 0,
                 'GUI_S09_COLD_ORIGINAL_READ_ONLY_DESKTOP_EXIT')
            if self.args.retained_claim_observation:
                save(ROOT / f'retained-claim-first-proof-guard-{self.args.resume_id}.json', dict(status='BLOCKED',
                    reason='Native original no longer offers the selected continuation',
                    observation=pin(STAGE / 'claim-original.json'), terminal=pin(STAGE / 'driver-result.json')))
            return False
        if retained_candidate:
            self.candidate_validator_status('before-continue')
        direction = dict(
            action='continue_candidate' if retained_candidate else 'first_proof',
            **original, proof_dispatched=bool(retained_candidate),
            candidate_transaction_id_hex=self.args.original_claim_candidate if retained_candidate else None,
            read_only_evidence_sha256=sha(retained_candidate or self.args.retained_claim_observation))
        exact(STAGE / 'claim-recovery-direction.json', base.encoded(direction))
        self.current_claim_direction = direction
        candidate = self.wait_desktop('claim-candidate.json', settled_bitcoin_clock=bool(retained_candidate))
        need(all(candidate.get(k) == value for k, value in original.items())
             and HEX.fullmatch(candidate.get('transaction_id_hex') or '')
             and (not retained_candidate or (candidate['transaction_id_hex'] == self.args.original_claim_candidate
                                             and self.validator_readiness_replies)),
             'GUI_S09_RECONCILES_EXACT_CEC_CLAIM_ORIGINAL')
        if retained_candidate:
            self.close_validator_readiness()
            save(ROOT / f'validator-readiness-result-{self.args.resume_id}.json', dict(
                status='PASS', transaction_id_hex=candidate['transaction_id_hex'],
                authenticated_reply_count=len(self.validator_readiness_replies),
                receipts=self.validator_readiness_replies))
        transaction = candidate['transaction_id_hex']
        height = self.included(transaction)
        self.export_cut(height)
        self.timed('settled_bitcoin_core_clock_for_signed_resolution',
                   lambda: self.refresh_settled_bitcoin_clock('final-cec-claim'))
        exact(STAGE / 'claim-included.json', base.encoded(dict(transaction_id_hex=transaction,
             command_id_hex=original['command_id_hex'], height=height, successor=height + 1)))
        terminal = self.wait_desktop('driver-result.json')
        need(terminal['status'] == 'PASS' and self.desktop_process.wait() == 0,
             'GUI_S09_COLD_FIRST_PROOF_ORDINARY_DESKTOP_EXIT')
        self.history_stop.set()
        self.history_thread.join()
        funding = dict(command_id=self.args.original_peer_fund_command, **self.args.original_peer_fund)
        self.timed('independent_accounting', lambda: self.account(
            setup, self.initial, self.bootstrap, funding, original['command_id_hex'], transaction))
        return True

    def candidate_validator_status(self, point):
        rows = []
        for node in self.run.manifest['validators']:
            status = self.fee_control(node, 'status', allow_status_busy=True)
            rows.append(dict(validator=node['operator_id'],
                status=None if status is None else {key: status.get(key) for key in (
                    'consensus_ready', 'financial_ready', 'sealed', 'effective_authority_hex',
                    'financial_authority_hex', 'pending_transition_id_hex')}))
        save(ROOT / f'candidate-validator-status-{self.args.resume_id}-{point}.json',
             dict(kind='read-only readiness', observed_at=int(time.time()), validators=rows))
        return rows

    def capture_original_candidate(self):
        original = self.args.original_desktop_claim
        transaction = self.args.original_claim_candidate
        label = f'native-claim-before-candidate-continuation-{self.args.resume_id}'
        request = ROOT / 'requests' / f'{label}.json'
        exact(request, base.encoded(dict(schema='cec-swaps-s09-capture-v1', owner=1, label=label,
             command=original['command_id_hex'], native_observation=dict(transaction=transaction,
             status='Candidate retained', last_error=None))))
        try:
            self.step('capture-command', CEC_SWAPS_S09_REQUEST=str(request))
        except RuntimeError as error:
            save(ROOT / f'retained-candidate-capture-refused-{self.args.resume_id}.json',
                 dict(status='REFUSED', code=str(error), request=pin(request)))
            return
        output = ROOT / 'results' / f'{label}-financial.json'
        actual = read(output)
        need(actual['transaction'] == transaction and actual['command_id'] == original['command_id_hex']
             and actual['native_command'] == original['native_command_hex']
             and actual['trade_id'] == original['trade_id_hex'] and actual['proof_dispatched'] is True
             and HEX.fullmatch(actual['candidate_sha256']) and HEX.fullmatch(actual['proof_sha256']),
             'GUI_S09_INDEPENDENT_PRE_CONTINUATION_CANDIDATE_AND_PROOF_BYTES')
        self.previous_candidate_capture = output

    def export_cut(self, height):
        with self.history_lock:
            # A wallet publishing H+1 itself needs its fresh signed H+2.
            self.history(height + 2)
            self.start_recovery_history(height + 2)

    def refresh_bitcoin_clock(self, scope):
        """Mine six wall-time blocks only while the desktop waits for its marker."""
        def sample():
            tip = self.core.rpc('getbestblockhash')
            header = self.core.rpc('getblockheader', [tip, 'true'])
            need(self.core.rpc('getrawmempool') == [], 'GUI_S09_CLOCK_REFRESH_REQUIRES_EMPTY_MEMPOOL')
            return dict(hash=tip, height=header['height'], tip_time=header['time'],
                        median_time_past=header['mediantime'], observed_at=int(time.time()))
        before = sample()
        self.core.refresh(self.capture.deadline_ns)
        after = sample()
        need(after['height'] == before['height'] + 6
             and self.core.rpc('getblockhash', [str(before['height'])]) == before['hash'],
             'GUI_S09_CLOCK_REFRESH_EXACT_EMPTY_SUCCESSORS')
        save(ROOT / 'core' / f'gui-clock-{scope}.json', dict(status='PASS', scope=scope,
            before=before, after=after, empty_mempool_at_both_edges=True))

    def settled_bitcoin_sample(self):
        proof = self.args.original_settled_bitcoin
        get = self.core.rpc
        tip = get('getbestblockhash')
        header = get('getblockheader', [tip, 'true'])
        need(get('getrawmempool') == [] and get('getblockhash', ['0']) == proof['same_genesis']
             and get('getblockhash', [str(proof['height'])]) == proof['tip'],
             'GUI_S09_SAME_SETTLED_BITCOIN_CORE_NO_MUTATIONS')
        for original in proof['originals']:
            raw = get('getrawtransaction', [original['core_transaction'], 'true'])
            need(raw['confirmations'] >= original['confirmations'] and raw['blockhash'] == original['block_hash'],
                 'GUI_S09_EXACT_ORIGINAL_CANONICAL_BITCOIN_TRANSACTIONS')
        fund, claim = (row['core_transaction'] for row in proof['originals'])
        refund = next(row for row in self.core.validated_setup['setup_transactions'] if row['kind'] == 'bob_refund_fee')
        points = [(fund, 1), (claim, 0), (claim, 1), (refund['transaction'], refund['vout'])]
        outputs = [get('gettxout', [transaction, str(vout), 'true']) for transaction, vout in points]
        need(get('gettxout', [fund, '0', 'true']) is None and all(outputs)
             and [sats(output['value']) for output in outputs] == proof['unchanged_sats']
             and get('getbestblockhash') == tip and get('getrawmempool') == [],
             'GUI_S09_SAME_CANONICAL_STOCK_AND_CONSUMED_BITCOIN_ESCROW')
        return dict(hash=tip, height=header['height'], median_time_past=header['mediantime'],
                    tip_time=header['time'], observed_at=int(time.time()))

    def refresh_settled_bitcoin_clock(self, scope='cold-cec-claim'):
        before = self.settled_bitcoin_sample()
        count = 0
        if before['observed_at'] - before['median_time_past'] >= 170:
            self.core.refresh(self.capture.deadline_ns)
            count = 6
        after = self.settled_bitcoin_sample()
        need(after['height'] == before['height'] + count
             and self.core.rpc('getblockhash', [str(before['height'])]) == before['hash'],
             'GUI_S09_SETTLED_BITCOIN_CLOCK_EXACT_EMPTY_SUCCESSORS')
        coinbase_sats = []
        for height in range(before['height'] + 1, after['height'] + 1):
            digest = self.core.rpc('getblockhash', [str(height)])
            block = self.core.rpc('getblock', [digest, '2'])
            need(len(block['tx']) == 1 and len(block['tx'][0]['vin']) == 1
                 and 'coinbase' in block['tx'][0]['vin'][0], 'GUI_S09_CLOCK_ONLY_REGTEST_SUBSIDY')
            coinbase_sats.append(sum(sats(output['value']) for output in block['tx'][0]['vout']))
        save(ROOT / 'core' / f'gui-clock-{scope}-{self.args.resume_id}.json', dict(status='PASS',
            before=before, after=after, empty_successors=count, coinbase_only_sats=coinbase_sats,
            empty_mempool_at_both_edges=True,
            preserved_original_settlement=True, controller_sha256=sha(Path(__file__).resolve())))

    def settle_bitcoin(self, setup, trade):
        desktop = self.wait_desktop('funding-effect.json')
        for key in ('transaction_id_hex', 'attempt_id_hex'):
            need(isinstance(desktop.get(key), str) and HEX.fullmatch(desktop[key]), 'GUI_S09_EXACT_DESKTOP_FUND_ID')
        txid = bytes.fromhex(desktop['transaction_id_hex'])[::-1].hex()
        if self.args.retained_desktop_funding:
            need(desktop['transaction_id_hex'] == self.args.original_bitcoin_fund['native_transaction_id_hex']
                 and desktop['attempt_id_hex'] == self.args.original_bitcoin_fund['retained_attempt_id_hex'],
                 'GUI_S09_COLD_DESKTOP_REDISCOVERS_SAME_BITCOIN_ATTEMPT')
        need(self.core.rpc('getrawmempool', deadline_ns=self.capture.deadline_ns) == [txid],
             'GUI_S09_REAL_DESKTOP_FUND_IN_MEMPOOL')
        self.core.mine(2, self.capture.deadline_ns)
        confirmed = self.core.rpc('getrawtransaction', [txid, 'true'], deadline_ns=self.capture.deadline_ns)
        need(confirmed.get('txid') == txid and confirmed.get('confirmations', 0) >= 2,
             'GUI_S09_ORIGINAL_DESKTOP_BITCOIN_FUND_CANONICAL')
        save(ROOT / f'original-bitcoin-fund-core-{self.args.resume_id or "initial"}.json', dict(
            status='PASS', attempt_id_hex=desktop['attempt_id_hex'],
            native_transaction_id_hex=desktop['transaction_id_hex'], core_transaction=txid,
            block_hash=confirmed['blockhash'], confirmations=confirmed['confirmations'],
            preconfirmation_mempool_size=1))
        # The existing external owner helper refreshes Core immediately
        # before Track and each peer signing step.
        self.external('carol-track-funding', 2, trade, dict(operation='track_funding',
            transaction_id_hex=desktop['transaction_id_hex']))
        self.intake(2, 'carol-fresh-bitcoin-claim', require_selected_cut=True)
        self.transact_bitcoin('external-claim', 2, trade, dict(kind='Claim',
            fee_coin=setup['coins']['carol_claim_fee'], fee_sats=setup['fee_satoshis']['Claim']), secret=True)
        receipt = read(ROOT / 'results/external-terminal-external-claim.json')
        tx = self.core.rpc('getrawtransaction', [bytes.fromhex(receipt['transaction_id_hex'])[::-1].hex(), 'true'],
                           deadline_ns=self.capture.deadline_ns)
        need(tx['confirmations'] >= 2, 'GUI_S09_PEER_BITCOIN_CLAIM_CANONICAL')
        through = self.refresh_terminal_history()
        self.refresh_bitcoin_clock('before-desktop-observation')
        exact(STAGE / 'peer-btc-claim.json', base.encoded(dict(transaction_id_hex=receipt['transaction_id_hex'],
            attempt_id_hex=receipt['attempt_id_hex'], confirmations=tx['confirmations'],
            cec_height=through - 2, cec_successor=through - 1)))

    def account(self, setup, initial, bootstrap, funding, command, claim_tx):
        trade, fund_tx = funding['trade_id_hex'], funding['transaction_id_hex']
        self.refresh_terminal_history()
        if 2 not in self.residents:
            self.open_resident(2)
        peer = self.external('peer-terminal-native-observation', 2, trade, dict(operation='abort'))
        self.close_resident(2, 'peer-final-stop')
        self.capture_financial(2, 'native-fund', funding['command_id'], fund_tx)
        self.capture_financial(1, 'native-claim', command, claim_tx)
        final = self.snapshot('final')
        cut = final[0]['height']
        payout = [n for n in final[1]['notes'] if n['origin'] == claim_tx and n['index'] == 0]
        need(len(payout) == 1, 'GUI_S09_ACTUAL_PAID_PAYOUT_NOTE')
        observed = peer['abort_observation']
        journey = dict(checked_height=cut, trade_id_hex=trade, original_payout=payout[0]['nullifier'],
            native_transactions=[bootstrap['transaction'], fund_tx, claim_tx],
            native_escrow_commitment=observed['native_escrow_commitment_hex'],
            native_escrow_consumption=observed['native_consumption_hex'])
        selections = dict(genesis_inputs=read(ROOT / 'trade.json')['genesis_inputs'],
            bootstrap=read(ROOT / 'results/bootstrap-inputs.json'),
            fund=read(ROOT / 'results/native-fund-financial.json'),
            claim=read(ROOT / 'results/native-claim-financial.json'))
        previous = getattr(self, 'previous_candidate_capture', None)
        if previous:
            original = read(previous)
            need(all(selections['claim'][key] == original[key] for key in (
                'transaction', 'command_id', 'native_command', 'trade_id', 'candidate_sha256', 'proof_sha256',
                'proof_dispatched', 'inputs')), 'GUI_S09_FINAL_REUSES_ORIGINAL_CANDIDATE_AND_PROOF')
        claim_original = self.marker('claim-original.json')
        need(selections['claim']['command_id'] == claim_original['command_id_hex']
             and selections['claim']['native_command'] == claim_original['native_command_hex']
             and selections['claim']['proof_dispatched'] is True
             and selections['fund']['proof_dispatched'] is True,
             'GUI_S09_ORIGINAL_PROOF_DISPATCH_REPLAY_JOIN')
        capture = self.capture.call('gui-s09-final-signed-replay', [self.run.binary('generator'), '__replay',
            ROOT / 'native', ROOT / 'history', str(cut)], timeout=900)
        native = verify_native(read(capture / 'stdout'), initial, final, journey, selections, include_onward=False)
        native['full_replay_sha256_hex'] = sha(capture / 'stdout')
        native['originals'] = {
            role: {field: selections[role][field] for field in (
                'command_id', 'native_command', 'transaction', 'candidate_sha256', 'proof_sha256',
                'proof_dispatched', 'frames', 'locks')}
            for role in ('fund', 'claim')
        }
        native['originals']['claim']['request_sha256'] = claim_original['request_hash_hex']
        if previous:
            native['originals']['claim']['matching_pre_continuation_capture'] = pin(previous)
        save(ROOT / 'native-accounting.json', native)
        funding_stage = self.args.retained_desktop_claim.parent.parent if self.args.retained_desktop_claim else STAGE
        desktop_fund = read(funding_stage / 'funding-effect.json')
        confirm = read(funding_stage / 'funding-confirmed.json')
        need(confirm['terms_digest_hex'] == read(ROOT / 'trade.json')['terms_digest'],
             'GUI_S09_OWNER_BITCOIN_FUND_AGREEMENT')
        peer_claim = read(ROOT / 'results/external-terminal-external-claim.json')
        external = verify_bitcoin(self.core, setup, [
            dict(action='Fund', owner=1, owner_confirmation=confirm, **desktop_fund), peer_claim,
        ], {'carol': peer}, 10000, desktop_funding=True)
        need(native['trade_id_hex'] == external['trade_id_hex']
             and native['native_backing'] == external['native_backing'], 'GUI_S09_ONE_ORIGINAL_CROSS_CHAIN_JOIN')
        save(ROOT / 'bitcoin-accounting.json', external)


class PretradeResume(DesktopJourney):
    """Reopen the original signed chain and custody before the peer's Bitcoin Claim."""

    def __init__(self, args):
        super().__init__(args, restored=True)
        self.plan = shared.policy(ROOT / 'reviewed-plan.json')
        artifacts = shared.module('gui_s09_resume_artifacts', C / 'scripts/cec_artifacts.py')
        store = artifacts.Store(create=False)
        runtime = read(ROOT / 'runtime.json')
        _, build = base.validated_build_selection(store, runtime['runtime_build'])
        _, workers = base.validated_build_selection(store, runtime['worker_build'])
        need(set(build['roles']) == shared.RUNTIME and set(workers['roles']) == shared.WORKERS
             and build['provenance'] == workers['provenance'], 'GUI_S09_ORIGINAL_ROLE_CLOSURE')
        for name, row in build['provenance']['source_files'].items():
            path = args.role_sources.get(name, C / name)
            need(sha(path) == row['sha256'], 'GUI_S09_ORIGINAL_CEC_SOURCE_CHANGED')
        for name, digest in build['provenance']['cargo_locks'].items():
            need(sha(C / name) == digest, 'GUI_S09_ORIGINAL_RUNTIME_LOCK_CHANGED')
        base.Journey.__init__(self)
        self.resuming = True
        self.finalizing = self.resuming_bootstrap = self.service_restore_completed = False
        self.service_restore_id = args.retention_id
        self.active_indices = [0, 1, 2, 3]
        self.residents = {}
        self.owner_captures = []
        self.pool = ThreadPoolExecutor(max_workers=3)
        self.ready_lock = threading.Lock()
        self.timings = []
        self.timing_events = ROOT / 'timing-events'
        self.bootstrap = read(ROOT / 'results/bootstrap.json')
        self.initial = [read(ROOT / f's09-original-reopened-owner-{i}-snapshot.json') for i in range(3)]

    def execute(self):
        parent = read(ROOT / 'controller-parent.json')
        self.total_deadline_ns = parent['deadline_monotonic_ns']
        need(parent['boot_id'] == Path('/proc/sys/kernel/random/boot_id').read_text().strip()
             and time.monotonic_ns() < self.total_deadline_ns
             and parent['budget_seconds'] == self.plan['controller_seconds']
             and parent['cleanup_reserve_seconds'] == self.plan['cleanup_reserve_seconds'],
             'GUI_S09_EXACT_ORIGINAL_LIVE_PARENT')
        self.capture.deadline_ns = self.total_deadline_ns - parent['cleanup_reserve_seconds'] * 10**9
        self.recovery_deadline_ns = self.capture.deadline_ns
        restore_path = self.args.retention
        restore_env = ({'CEC_W21_S09_FIRST_RETENTION_SHA256': sha(restore_path)} if self.service_restore_id == 'first'
                       else {'CEC_SWAPS_S09_RETENTION_ID': self.service_restore_id})
        private_dir(ROOT / 'service-inputs/w')
        success = False
        native_started = False
        bitcoin = shared.module('gui_s09_retained_bitcoin', C / 'scripts/cec-swap-btc-s09-local.py')
        try:
            with bitcoin.LocalCore(ROOT) as self.core:
                setup = self.timed('verify_original_regtest', self.verify_original_core)
                self.timed('same_root_protected_service_restore', lambda: shared.phase(
                    self.capture, self.roles, 'restore-services', **restore_env))
                self.service_restore_completed = True
                self.start_recovery_history(self.args.verified_cut + 1)
                self.clock(resume=True)
                native_started = True  # A partial launch must still run native Stop.
                self.timed('same_root_signed_native_restart', lambda: self.lifecycle('gui-s09-native-resume', 'start',
                    deadline_ns=self.capture.deadline_ns))
                self.included(self.bootstrap['transaction'])
                self.refresh_terminal_history()
                self.timed('retained_provider_ready', self.start_providers)
                self.select_desktop_artifact()
                if self.args.retained_desktop_claim:
                    success = self.finish_cold_claim(setup)
                else:
                    carol = read(ROOT / 'negotiation.json')['peer_approval_id_hex']
                    self.drive_trade(setup, self.initial, self.bootstrap, carol)
                    success = True
        finally:
            try:
                self.own_process_cleanup()
            finally:
                if native_started or self.service_restore_completed:
                    self.shutdown(success)
                else:
                    self.capture.stop()
                    self.pool.shutdown(wait=True, cancel_futures=True)
        if success:
            self.record_completion()

    def verify_original_core(self):
        setup = self.core.validate(self.capture.deadline_ns)
        if self.args.retained_desktop_claim:
            verified = self.settled_bitcoin_sample()
            proof = self.args.original_settled_bitcoin
            need(verified['height'] == proof['height'] and verified['hash'] == proof['tip'],
                 'GUI_S09_EXACT_STOPPED_SETTLED_BITCOIN_TIP')
            save(ROOT / f'original-regtest-{self.args.resume_id}.json', dict(status='PASS', cut=verified,
                original_settlement=pin(self.args.retained_settled_core)))
            return setup
        tip = self.core.rpc('getbestblockhash')
        expected_height = 103
        expected_tip = None
        txid = None
        if self.args.retained_peer_fund:
            refresh = read(self.args.retained_bitcoin_clock)
            expected_height, expected_tip = refresh['after']['height'], refresh['after']['hash']
            need(self.core.rpc('getblockhash', [str(refresh['before']['height'])]) == refresh['before']['hash'],
                 'GUI_S09_ORIGINAL_CLOCK_RECORDED_LINEAGE')
        if self.args.retained_desktop_funding:
            proof = self.args.original_bitcoin_fund
            txid = proof['core_transaction']
            need(proof['height'] == expected_height and proof['tip'] == expected_tip,
                 'GUI_S09_ORIGINAL_BITCOIN_FUND_EXACT_TIMING_LINEAGE')
        mempool = [] if txid is None else [txid]
        need(self.core.rpc('getblockcount') == expected_height and self.core.rpc('getrawmempool') == mempool
             and self.core.rpc('getblockhash', [str(expected_height)]) == tip
             and (expected_tip is None or tip == expected_tip)
             and self.core.rpc('getblockheader', [tip, 'true'])['confirmations'] >= 1,
             'GUI_S09_CORE_REOPEN_NO_SWAP_OR_CLOCK_EFFECT')
        for row in setup['setup_transactions']:
            coin = self.core.rpc('gettxout', [row['transaction'], str(row['vout']), 'true'])
            actor = 'carol' if row['kind'] == 'carol_claim_fee' else 'bob'
            if txid is not None and row['kind'] == 'bob_funding':
                spent = self.core.rpc('getrawtransaction', [txid, 'true'])
                need(coin is None and spent['txid'] == txid and spent.get('confirmations', 0) == 0
                     and len(spent['vin']) == 1 and spent['vin'][0]['txid'] == row['transaction']
                     and spent['vin'][0]['vout'] == row['vout']
                     and sorted(sats(out['value']) for out in spent['vout']) == proof['output_satoshis'],
                     'GUI_S09_EXACT_RETAINED_MEMPOOL_ORIGINAL_PAYS_SELECTED_INPUT')
                continue
            need(coin is not None and coin['confirmations'] >= 2
                 and self.core.rpc('getrawtransaction', [row['transaction'], 'true'])['confirmations'] >= 2
                 and setup['actors'][actor]['script'] == coin['scriptPubKey']['hex']
                 and sats(coin['value']) == row['satoshis'],
                 'GUI_S09_EXACT_UNSPENT_ORIGINAL_SETUP_COIN')
        need(self.core.rpc('getbestblockhash') == tip and self.core.rpc('getrawmempool') == mempool,
             'GUI_S09_INDEPENDENT_CORE_STABLE_TIP')
        save(ROOT / f'original-regtest-{self.args.resume_id}.json', dict(status='PASS',
            height=expected_height, genesis=setup['genesis'], tip=tip,
            confirmed_original_setup_coins=3 - len(mempool), mempool_count=len(mempool), same_regtest=True,
            original_desktop_funding=txid))
        return setup


def original_role_sources(provenance):
    """Keep the original compiled peer roles bound across the app-only repair."""
    snapshots = C / '.local/gui-s09-build/r1-original-role-sources'
    paths = {'scripts/wallet-gui-s09.py': ROOT / 'r1-original-controller.py'}
    head = provenance['source_head']
    need(re.fullmatch(r'[a-f0-9]{40}', head), 'GUI_S09_ORIGINAL_SOURCE_HEAD')
    for name in RETAINED_ROLE_SOURCES:
        path = snapshots / name
        row = provenance['source_files'].get(name)
        if row is None:
            original_bytes = subprocess.check_output(['git', 'show', f'{head}:{name}'], cwd=C)
            digest = hashlib.sha256(original_bytes).hexdigest()
        else:
            digest = row['sha256']
        info = path.lstat()
        need(path.resolve(strict=True) == path and stat.S_ISREG(info.st_mode)
             and stat.S_IMODE(info.st_mode) == 0o400 and info.st_uid == os.geteuid()
             and info.st_nlink == 1 and sha(path) == digest,
             'GUI_S09_RETAINED_ORIGINAL_COMPILED_ROLE_SOURCE')
        paths[name] = path
    return paths


def stopped_peer_fund(args, replay, requests):
    ready_path = args.retained_peer_fund
    stage = ready_path.parent
    query_path = args.retained_peer_fund_query
    clock_path = args.retained_bitcoin_clock
    need(ready_path.name == 'escrow-ready.json' and stage.parent == ROOT / 'desktop-attempts'
         and query_path.parent == ROOT / 'results' and re.fullmatch(r'native-fund-query-[0-9]+\.json', query_path.name)
         and clock_path.parent == ROOT / 'core' and clock_path.name.startswith('gui-clock-before-desktop-bitcoin-fund')
         and len(requests) == 1 and requests[0]['label'] == 'native-fund'
         and requests[0]['approve'] is True,
         'GUI_S09_EXACT_PREVIOUS_FUNDED_FIXTURE_SCOPE')
    paths = [ready_path, query_path, clock_path, stage / 'escrow-handoff.json',
             stage / 'driver-result.json', stage / 'webview-journey/journey.json', ROOT / 'peer-premature-refund.json']
    for path in paths:
        private(path)
    ready, query, clock, handoff, driver, evidence, refund = map(read, paths)
    need(driver['status'] == 'FAIL' and driver['evidence_sha256'] == sha(paths[5])
         and not any(row.get('approval_clicked') for row in evidence['actions'])
         and clock['status'] == 'PASS' and clock['empty_mempool_at_both_edges'] is True
         and clock['after']['height'] == clock['before']['height'] + 6
         and HEX.fullmatch(clock['before']['hash']) and HEX.fullmatch(clock['after']['hash']),
         'GUI_S09_STOPPED_NO_DESKTOP_EFFECT_AND_ORIGINAL_CORE_CLOCK')
    response, record = query['response'], replay['monetary_records'][1]
    original = response['swap']
    command = response['command_id']
    need(response['status'] == 'observed' and COMMAND.fullmatch(command)
         and command == query['original_command_id'] == query['local_request_id']
         and original['original']['action'] == 'fund' and original['original']['proof_dispatched'] is True
         and original['original']['acknowledged'] is True and original['original']['fee_atoms'] == '1'
         and all(HEX.fullmatch(original[name]) for name in (
             'trade_id_hex', 'native_command_hex', 'request_sha256_hex', 'transaction_id_hex'))
         and original['trade_id_hex'] == refund['trade_id_hex'] and refund['status'] == 'PASS'
         and not refund['retained'] and not refund['dispatched']
         and original['transaction_id_hex'] == ready['transaction_id_hex'] == record['transaction']
         and ready['transaction_id_hex'] == handoff['funding_transaction_hex']
         and record['height'] == ready['height'] and ready['successor'] == ready['height'] + 1
         and ready['successor'] <= replay['height'] and int(record['fee']) == 1,
         'GUI_S09_STOPPED_SIGNED_EXACT_ONLY_ORIGINAL_PEER_FUND')
    args.original_peer_fund, args.original_peer_fund_command = original, command


def stopped_bitcoin_fund(args):
    receipt = args.retained_desktop_funding
    stage = receipt.parent.parent
    result = stage / 'driver-result.json'
    selected_app = stage / 'desktop-artifacts.json'
    proof_path = args.retained_core_funding
    need(stage.parent == ROOT / 'desktop-attempts' and receipt.name == 'journey.json'
         and receipt.parent.name == 'webview-journey' and proof_path.parent == ROOT,
         'GUI_S09_EXACT_POST_SUBMIT_ORIGINAL_SCOPE')
    for path in (receipt, result, selected_app, proof_path):
        private(path, 4 << 20)
    evidence, driver, selected, proof = map(read, (receipt, result, selected_app, proof_path))
    need(driver['status'] == 'FAIL' and driver['evidence_sha256'] == sha(receipt)
         and selected['app']['sha256_hex'] == evidence['executable_sha256'],
         'GUI_S09_EXACT_PREVIOUS_ORDINARY_BTC_FUND_EXECUTION')
    binary(Path(selected['app']['path']), evidence['executable_sha256'])
    actions = evidence['actions']
    need([row['action'] for row in actions] == [
             'import_escrow', 'prepare_bitcoin_fund', 'sign_bitcoin_fund', 'submit_bitcoin_fund']
         and all(row['approval_clicked'] is True and row['outcome']['status'] == 'Observed' for row in actions),
         'GUI_S09_ONE_APPROVAL_EACH_ON_EXACT_ORIGINAL_BITCOIN_FUND_PATH')
    def field(row, section, label):
        values = [fact['value'] for fact in row[section]['facts'] if fact['label'] == label]
        need(len(values) == 1 and HEX.fullmatch(values[0]), 'GUI_S09_RETAINED_NATIVE_BITCOIN_DIGEST')
        return values[0]
    imported, prepared, signed, submitted = actions
    attempt = field(prepared, 'outcome', 'Bitcoin attempt ID')
    transaction = field(submitted, 'outcome', 'Transaction ID')
    need(field(imported, 'review', 'Transaction ID') == args.original_peer_fund['transaction_id_hex']
         and all(field(row, 'review', 'Bitcoin attempt ID') == attempt for row in (signed, submitted))
         and all(field(row, 'review', 'Transaction ID') == transaction for row in (prepared, signed, submitted))
         and field(signed, 'outcome', 'Transaction ID') == transaction
         and proof['status'] == 'PASS' and proof['isolated_loopback'] is True
         and proof['owned_core_stopped'] is True and proof['mempool_count'] == 1 and proof['confirmations'] == 0
         and proof['core_transaction'] == bytes.fromhex(transaction)[::-1].hex()
         and proof['native_transaction_id_hex'] == transaction and proof['retained_attempt_id_hex'] == attempt
         and proof['other_two_setup_outputs_unspent'] is True
         and proof['original_funding_input_satoshis'] == 1010000 and proof['output_satoshis'] == [9000, 1000000]
         and proof['actual_fee_satoshis'] == 1000, 'GUI_S09_ONE_RETAINED_SUBMIT_MATCHES_EXACT_CORE_MEMPOOL')
    args.original_bitcoin_fund = proof


def stopped_claim_original(args):
    receipt = args.retained_desktop_claim
    stage = receipt.parent.parent
    paths = (receipt, stage / 'driver-result.json', stage / 'funding-effect.json', stage / 'funding-confirmed.json',
             stage / 'peer-btc-claim.json', ROOT / 'results/external-terminal-external-claim.json',
             args.retained_settled_core)
    need(stage.parent == ROOT / 'desktop-attempts' and receipt.parent.name == 'webview-journey'
         and receipt.name == 'journey.json' and args.retained_settled_core.parent == ROOT,
         'GUI_S09_EXACT_STOPPED_CEC_CLAIM_EVIDENCE_SCOPE')
    for path in paths:
        private(path, 4 << 20)
    evidence, driver, funding, confirm, advertised, peer, settled = map(read, paths)
    actions = evidence['actions']
    need(driver['status'] == 'FAIL' and driver['evidence_sha256'] == sha(receipt)
         and evidence['executable_sha256'] == read(args.retained_desktop_funding)['executable_sha256']
         and [row['action'] for row in actions] == ['confirm_bitcoin_fund', 'observe_bitcoin', 'claim']
         and all(row['approval_clicked'] is True for row in actions)
         and [row['outcome']['status'] for row in actions] == ['Observed', 'Observed', 'Accepted']
         and actions[-1]['ipc_response_withheld'] is True and not (stage / 'claim-original.json').exists(),
         'GUI_S09_ONE_WARM_CEC_CLAIM_ACK_ACTUALLY_WITHHELD')
    fields = {row['label']: row['value'] for row in actions[-1]['outcome']['facts']}
    original = dict(command_id_hex=fields['Original ID'], native_command_hex=fields['Native command ID'],
                    request_hash_hex=fields['Request SHA-256'], trade_id_hex=fields['Trade ID'])
    fund, claim = settled['originals']
    need(COMMAND.fullmatch(original['command_id_hex'])
         and HEX.fullmatch(original['native_command_hex']) and HEX.fullmatch(original['request_hash_hex'])
         and original['trade_id_hex'] == args.original_peer_fund['trade_id_hex']
         and funding['transaction_id_hex'] == confirm['transaction_id_hex'] == fund['native_transaction_id_hex']
         and funding['attempt_id_hex'] == confirm['attempt_id_hex']
             == args.original_bitcoin_fund['retained_attempt_id_hex']
         and funding['transaction_id_hex'] == args.original_bitcoin_fund['native_transaction_id_hex']
         and int(confirm['paid_sats']) == 1000 and int(confirm['unresolved_reserved_sats']) == 0
         and peer['owner'] == 2 and peer['action'] == 'Claim' and peer['canonical_charge']['paid'] == 1000
         and peer['transaction_id_hex'] == advertised['transaction_id_hex'] == claim['native_transaction_id_hex']
         and peer['attempt_id_hex'] == advertised['attempt_id_hex']
         and claim['block_hash'] == peer['canonical_charge']['block']['hash']
         and fund['block_hash'] == confirm['block_hash']
         and settled['status'] == 'PASS' and settled['isolated_loopback'] is True
         and settled['owned_core_stopped'] is True and settled['mempool_count'] == 0
         and settled['unchanged_sats'] == [9000, 1000000, 99000, 100000],
         'GUI_S09_SAME_WARM_CEC_CLAIM_AND_TWO_CANONICAL_BITCOIN_ORIGINALS')
    args.original_desktop_claim = original
    args.original_settled_bitcoin = settled


def first_proof_available(observation):
    """Preparing and Intent retained both precede the durable proof marker."""
    return (observation['original_stage'] in ('Preparing', 'Intent retained')
            and observation['transaction_id_hex'] is None and observation['can_reconcile'] is True
            and observation['no_new_approval'] is True
            and observation.get('counts') == dict(approve_swap_action=0, prepare_swap_action=0,
                                                   query_swap_original=1, approve_swap_find=0))


def candidate_continue_available(observation, expected):
    return (HEX.fullmatch(expected) is not None and observation['transaction_id_hex'] == expected
            and observation['original_stage'] in ('Candidate retained', 'Historical protection recorded')
            and observation['can_reconcile'] is True and observation['no_new_approval'] is True
            and observation.get('counts') == dict(approve_swap_action=0, prepare_swap_action=0,
                                                   query_swap_original=1, approve_swap_find=0))


def stopped_claim_query(args, marker):
    stage = marker.parent
    journey = stage / 'webview-journey/journey.json'
    driver = stage / 'driver-result.json'
    log = stage / 'webview-journey/webdriver.log'
    controller = ROOT / f'retained-claim-query-{stage.name}.json'
    need(stage.parent == ROOT / 'desktop-attempts' and marker.name == 'claim-original.json'
         and re.fullmatch(r'pretrade-[0-9]{2,}', stage.name),
         'GUI_S09_EXACT_COLD_CEC_CLAIM_OBSERVATION_SCOPE')
    for path in (marker, journey, driver, log, controller):
        private(path, 4 << 20)
    observed, evidence, terminal, query = map(read, (marker, journey, driver, controller))
    expected = args.original_desktop_claim
    need(all(observed.get(key) == value for key, value in expected.items())
         and observed['observed_native_command_hex'] == expected['native_command_hex']
         and observed['prior_receipt_sha256'] == sha(args.retained_desktop_claim)
         and query['status'] == 'PASS' and query['observation'] == observed
         and query['source_receipt'] == pin(args.retained_desktop_claim),
         'GUI_S09_SAME_ORIGINAL_COLD_READ')
    checks = evidence['checks']
    pid = observed['process']['pid']
    analyzer = re.compile((rf'^swap owner cleanup pid={pid} proof_jobs_started=(\d+) '
                           r'network_jobs_started=(\d+) unfinished_workers=(\d+) terminal_error=([^\r\n]+)$').encode(),
                          re.MULTILINE)
    counters = analyzer.findall(log.read_bytes())
    need(terminal['status'] == 'OBSERVED' and terminal['evidence_sha256'] == sha(journey)
         and evidence['result'] == 'OBSERVED' and not evidence['actions']
         and observed['process'] in evidence['closed']
         and checks['retained_claim_observation'] == observed
         and len(counters) == 1 and counters[0] == (b'0', b'0', b'0', b'none')
         and checks['observation_only_owner_counters'] == [
             dict(proof_jobs_started=0, network_jobs_started=0)],
         'GUI_S09_COLD_ACTUAL_TERMINAL_ZERO_WORK_NO_PROOF')
    return observed, evidence


def stopped_claim_observation(args):
    marker = args.retained_claim_observation
    observed, evidence = stopped_claim_query(args, marker)
    need(first_proof_available(observed), 'GUI_S09_SAME_ORIGINAL_COLD_PRE_DISPATCH_READ')
    historical_app = args.retained_desktop_claim_app_receipt
    warm_selection = args.retained_desktop_claim.parent.parent / 'desktop-artifacts.json'
    cold_selection = marker.parent / 'desktop-artifacts.json'
    need(historical_app.parent == C / '.local/gui-s09-build', 'GUI_S09_EXACT_HISTORICAL_CLAIM_RECEIPT_LOCATION')
    for path in (historical_app, warm_selection, cold_selection):
        private(path, 4 << 20)
    build = read(historical_app)
    selected = build['app']
    inputs = build['build_input_seal']
    seal = Path(inputs['path'])
    private(seal, 4 << 20)
    need(sha(seal) == inputs['sha256_hex'] and selected == read(warm_selection)['app'] == read(cold_selection)['app']
         and selected['sha256_hex'] == evidence['executable_sha256']
         == read(args.retained_desktop_claim)['executable_sha256'],
         'GUI_S09_EXACT_HISTORICAL_WARM_AND_COLD_CLAIM_IMAGE')
    binary(Path(selected['path']), selected['sha256_hex'])
    args.original_claim_app = selected


def stopped_claim_continuation(args):
    receipt = args.retained_claim_continuation
    stage = receipt.parent.parent
    query = stage / 'claim-original.json'
    terminal = stage / 'driver-result.json'
    direction = stage / 'claim-recovery-direction.json'
    app = stage / 'desktop-artifacts.json'
    log = stage / 'webview-journey/webdriver.log'
    need(stage.parent == ROOT / 'desktop-attempts' and receipt.parent.name == 'webview-journey'
         and receipt.name == 'journey.json' and re.fullmatch(r'pretrade-[0-9]{2,}', stage.name)
         and not (stage / 'claim-candidate.json').exists(), 'GUI_S09_EXACT_STOPPED_CLAIM_PROOF_ATTEMPT')
    for path in (receipt, query, terminal, direction, app, log):
        private(path, 4 << 20)
    evidence, observed, driver, gate, selection = map(read, (receipt, query, terminal, direction, app))
    original = args.original_desktop_claim
    need(driver['status'] == 'FAIL' and driver['evidence_sha256'] == sha(receipt)
         and evidence['executable_sha256'] == selection['app']['sha256_hex']
         and evidence['result'] == 'FAIL' and len(evidence['actions']) == 1
         and evidence['actions'][0]['action'] == 'reconcile' and evidence['actions'][0]['approval_clicked'] is True
         and evidence['actions'][0]['process'] == observed['process']
         and all(observed.get(key) == value for key, value in original.items())
         and observed['observed_native_command_hex'] == original['native_command_hex']
         and evidence['checks']['retained_claim_observation'] == observed and first_proof_available(observed)
         and gate == dict(action='first_proof', **original, proof_dispatched=False,
                          candidate_transaction_id_hex=None, read_only_evidence_sha256=sha(args.retained_claim_observation)),
         'GUI_S09_ACTUAL_ONE_PRIOR_SAME_CLAIM_RECONCILIATION')
    facts = {row['label']: row['value'] for row in evidence['actions'][0]['review']['facts']}
    trace = log.read_bytes()
    need(facts['Original ID'] == original['command_id_hex']
         and trace.count(b'PNDR_OWNER_PROOF stage=MARK_DISPATCH event=END status=PASS') == 1
         and trace.count(b'PNDR_OWNER_PROOF stage=WORKER event=START') == 1
         and trace.count(b'PNDR_OWNER_PROOF stage=WORKER event=END status=PASS') == 1,
         'GUI_S09_ALREADY_DISPATCHED_ONE_SUCCESSFUL_CLAIM_PROOF_QUERY_ONLY')
    binary(Path(selection['app']['path']), evidence['executable_sha256'])
    args.proof_attempt_original = query


def stopped_claim_candidate(args):
    marker = args.retained_claim_candidate_observation
    observed, evidence = stopped_claim_query(args, marker)
    stage = marker.parent
    candidate_path = stage / 'claim-candidate.json'
    app = stage / 'desktop-artifacts.json'
    build_receipt = args.retained_claim_candidate_app_receipt
    private(candidate_path)
    private(app)
    private(build_receipt, 16 << 10)
    candidate = read(candidate_path)
    selected = read(app)['app']
    build = read(build_receipt)
    seal = Path(build['build_input_seal']['path'])
    private(seal, 4 << 20)
    transaction = observed['transaction_id_hex']
    need(isinstance(transaction, str) and candidate_continue_available(observed, transaction)
         and all(candidate.get(key) == value for key, value in args.original_desktop_claim.items())
         and candidate['transaction_id_hex'] == transaction and candidate['process'] == observed['process']
         and candidate['new_claim_approval'] is False and candidate['no_new_approval'] is True
         and candidate['prior_continuation_receipt_sha256'] == sha(args.retained_claim_continuation)
         and build_receipt.parent == C / '.local/gui-s09-build'
         and build['app'] == selected and sha(seal) == build['build_input_seal']['sha256_hex']
         and evidence['executable_sha256'] == selected['sha256_hex']
         == read(args.retained_claim_continuation)['executable_sha256'],
         'GUI_S09_EXACT_ALREADY_PROVED_CANDIDATE_SAFE_NATIVE_CONTINUATION')
    binary(Path(selected['path']), selected['sha256_hex'])
    args.original_claim_candidate = transaction
    args.original_candidate_app = selected


def stopped_pretrade(args):
    need(re.fullmatch(r'pretrade-[0-9]{2,}', args.resume_id) is not None,
         'GUI_S09_VERSIONED_PRETRADE_ATTEMPT')
    args.physical_stage = ROOT / 'desktop-attempts' / args.resume_id
    private(args.verified_replay, 16 << 20)
    private(args.retention, 8 << 20)
    need(args.verified_replay.parent == ROOT and args.retention.parent == ROOT,
         'GUI_S09_ORIGINAL_REPLAY_AND_RETENTION_PATHS')
    retention = args.retention.stem
    need(retention == 'retained-services' or re.fullmatch(r'retained-services-[1-9][0-9]{0,19}', retention),
         'GUI_S09_EXPLICIT_ORIGINAL_RETENTION')
    args.retention_id = retention.removeprefix('retained-services-') if retention != 'retained-services' else 'first'
    need(read(args.retention)['schema'] == 'cec-swaps-s09-retained-services-v1', 'GUI_S09_ORIGINAL_SERVICE_SCHEMA')
    replay = read(args.verified_replay)
    bootstrap = read(ROOT / 'results/bootstrap.json')
    inputs = read(ROOT / 'results/bootstrap-inputs.json')
    args.verified_cut = replay['height']
    effects = 2 if args.retained_peer_fund else 1
    need(replay['status'] == 'VERIFIED_SIGNED_FULL_REPLAY' and replay['operation_count'] == effects
         and replay['signed_state_checkpoint']['signed_follow_on_height'] == args.verified_cut + 1
         and replay['monetary_records_complete'] is True and len(replay['monetary_records']) == effects
         and replay['monetary_records'][0]['transaction'] == bootstrap['transaction'] == inputs['transaction']
         and int(replay['monetary_records'][0]['fee']) == bootstrap['fee'] == 1
         and bootstrap['amount'] == 2 and inputs['bob_received']['eligible'] is True,
         'GUI_S09_INDEPENDENT_SINGLE_BOOTSTRAP_NO_SWAP_EFFECT')
    cleanups = [(int(path.stem.split('-')[1]), path) for path in ROOT.glob('cleanup-*.json')
                if re.fullmatch(r'cleanup-[0-9]+', path.stem)]
    args.previous_cleanup = max(cleanups, default=(0, ROOT / 'cleanup.json'))[1]
    stopped = read(args.previous_cleanup)
    need(stopped['native_stop_complete'] and not stopped['owner_stop_errors']
         and stopped['original_parent_deadline_ns'] == read(ROOT / 'controller-parent.json')['deadline_monotonic_ns']
         and not (ROOT / 'retention-pending.json').exists() and not (ROOT / 'journey-result.json').exists(),
         'GUI_S09_ORIGINAL_OWNED_LIFECYCLE_STOPPED')
    requests = [request for path in (ROOT / 'resident-2/inbox').glob('*.json') if
                ((request := read(path)).get('operation') or {}).get('op') == 'fund']
    if args.retained_peer_fund:
        stopped_peer_fund(args, replay, requests)
    else:
        need(not requests, 'GUI_S09_NO_RETAINED_PEER_FUND')
    if args.retained_desktop_funding:
        stopped_bitcoin_fund(args)
    claim_stage = None
    if args.retained_desktop_claim:
        stopped_claim_original(args)
        claim_stage = args.retained_desktop_claim.parent.parent
    if args.retained_claim_observation:
        stopped_claim_observation(args)
    if args.retained_claim_continuation:
        stopped_claim_continuation(args)
    if args.retained_claim_candidate_observation:
        stopped_claim_candidate(args)
    attempts = [STAGE, *(ROOT / 'desktop-attempts').glob('*')]
    approved = []
    for root in attempts:
        marker = root / 'claim-original.json'
        need((not os.path.lexists(marker) or marker in (args.retained_claim_observation,
                                                       getattr(args, 'proof_attempt_original', None),
                                                       args.retained_claim_candidate_observation))
             and (root == claim_stage or not any(os.path.lexists(root / name)
                                                for name in ('funding-effect.json', 'peer-btc-claim.json'))),
             'GUI_S09_PRETRADE_ATTEMPT_HAS_NO_UNADMITTED_MILESTONES')
        for name in ('terms-approved.json', 'escrow-handoff.json', 'escrow-ready.json'):
            marker = root / name
            if os.path.lexists(marker):
                private(marker)
                need(args.retained_peer_fund is not None and marker.read_bytes() ==
                     (args.retained_peer_fund.parent / name).read_bytes(), 'GUI_S09_AUTHENTICATED_PREVIOUS_HANDOFF_ONLY')
        receipt = root / 'webview-journey/journey.json'
        if receipt.is_file():
            private(receipt, 4 << 20)
            evidence = read(receipt)
            if receipt in (args.retained_desktop_funding, args.retained_desktop_claim, args.retained_claim_continuation):
                # Their original warm actions are checked against exact chain evidence above.
                continue
            for action in evidence.get('actions', []):
                if action.get('approval_clicked') is True:
                    need(action.get('action') == 'terms', 'GUI_S09_PREVIOUS_DESKTOP_NO_SWAP_EFFECT_APPROVAL')
                    approved.append((receipt, action))
    if args.retained_desktop_terms is None:
        need(not approved, 'GUI_S09_RETAINED_TERMS_RECEIPT_REQUIRED')
        return
    need(len(approved) == 1 and approved[0][0] == args.retained_desktop_terms,
         'GUI_S09_EXACT_SINGLE_DESKTOP_TERMS_APPROVAL')
    stage = args.retained_desktop_terms.parent.parent
    result = stage / 'driver-result.json'
    private(result, 16 << 10)
    need(read(result)['status'] == 'FAIL' and read(result)['evidence_sha256'] == sha(args.retained_desktop_terms),
         'GUI_S09_RETAINED_TERMS_SEALED_PREVIOUS_APP_RESULT')
    selected = approved[0][1]
    reviewed = {row['label']: row['value'] for row in selected['review']['facts']}
    outcome = selected['outcome']
    approved_facts = {row['label']: row['value'] for row in outcome['facts']}
    negotiated = read(ROOT / 'negotiation.json')
    approval = reviewed['Approval ID']
    need(outcome['status'] in ('Accepted', 'Observed') and HEX.fullmatch(approval)
         and approval == approved_facts['Approval ID'] == negotiated['peer_approval_id_hex']
         and reviewed['Trade terms'] == negotiated['terms_digest']
         and reviewed['Offer ID'] == negotiated['offer_id_hex'], 'GUI_S09_EXACT_RETAINED_NATIVE_TERMS_RECEIPT')
    build_receipt = args.retained_desktop_app_receipt
    private(build_receipt, 16 << 10)
    original_application = stage / 'desktop-artifacts.json'
    private(original_application, 16 << 10)
    old = read(build_receipt)
    selected_app = old['app']
    old_seal = Path(old['build_input_seal']['path'])
    private(old_seal, 4 << 20)
    need(build_receipt.parent == C / '.local/gui-s09-build'
         and selected_app == read(original_application)['app']
         and selected_app['sha256_hex'] == read(args.retained_desktop_terms)['executable_sha256']
         and old['build_input_seal']['sha256_hex'] == sha(old_seal), 'GUI_S09_EXACT_RETAINED_APP_BUILD_RECEIPT')
    binary(Path(selected_app['path']), selected_app['sha256_hex'])
    args.retained_desktop_app = selected_app
    args.retained_desktop_approval = approval


def supervise_desktop_relay(argv, env, stage):
    """Keep the authenticated host desktop relay outside the private PID tree."""
    with subprocess.Popen(argv, env=env) as isolated:
        relay = None
        try:
            while isolated.poll() is None:
                pins = stage / 'desktop-artifacts.json'
                if relay is None and pins.is_file() and (stage / 'selection.json').is_file():
                    private(pins, 16 * 1024)
                    app = read(pins)['app']
                    binary(Path(app['path']), app['sha256_hex'])
                    with (stage / 'host-relay.stdout').open('xb') as out, (stage / 'host-relay.stderr').open('xb') as err:
                        relay = subprocess.Popen(['/usr/bin/python3', '-B', str(DESKTOP), '--host-relay',
                            '--stage', str(stage), '--app', app['path'], '--app-sha256', app['sha256_hex']],
                            stdin=subprocess.PIPE, stdout=out, stderr=err)
                if relay is not None and relay.poll() is not None:
                    raise RuntimeError('GUI_S09_OWNED_HOST_RELAY_TERMINAL')
                time.sleep(.25)
            return isolated.returncode
        finally:
            if isolated.poll() is None:
                isolated.terminate()
            if relay is not None:
                relay.stdin.close()
                relay.wait()


def run(args):
    need((ROOT / 'offline-validation.json').is_file(), 'GUI_S09_PREPARE_BEFORE_RUN')
    need(ROOT.resolve(strict=True) == ROOT and DESKTOP.resolve(strict=True) == DESKTOP
         and DESKTOP.is_file(), 'GUI_S09_CANONICAL_MAINTAINED_DESKTOP')
    provenance = read(ROOT / 'artifact-bindings.json')['runtime']['provenance']
    frozen = provenance['build_metadata']['compiler_roles']
    quote = frozen['quote_fixture']
    need(str(args.quote_fixture) == quote['path'] and args.quote_fixture_sha256 == quote['sha256_hex'],
         'GUI_S09_QUOTE_EXECUTABLE_PREPARED_PROVENANCE')
    args.quote_image = binary(args.quote_fixture, args.quote_fixture_sha256)
    if args.desktop_app_receipt is None:
        need(args.desktop_app_sha256 is not None, 'GUI_S09_EXACT_DESKTOP_PIN_REQUIRED')
        binary(args.desktop_app, args.desktop_app_sha256)
    else:
        need(args.desktop_app_sha256 is None and args.desktop_app_receipt.is_absolute()
             and args.desktop_app_receipt.parent.resolve(strict=True) == args.desktop_app_receipt.parent
             and args.desktop_app_receipt.parent == C / '.local/gui-s09-build', 'GUI_S09_DESKTOP_BUILD_RECEIPT_PATH')
    try:
        host = int(os.environ.get('CEC_GUI_S09_HOST_NETNS', '0'))
    except ValueError:
        raise RuntimeError('GUI_S09_HOST_NAMESPACE_FORMAT') from None
    here = Path('/proc/self/ns/net').stat().st_ino
    mounted = [ROOT / name for name in ('p', 'q', 'r', 'service-inputs', 'public-contacts')]
    if host == 0:
        stage = STAGE
        if args.resume_id:
            stopped_pretrade(args)
            private_dir(args.physical_stage.parent)
            need(not os.path.lexists(args.physical_stage), 'GUI_S09_VERSIONED_NEW_DESKTOP_OUTPUTS')
            private_dir(args.physical_stage)
            stage = args.physical_stage
        else:
            private_dir(STAGE)
        for directory in mounted:
            private_dir(directory)
            need(not any(directory.iterdir()), 'GUI_S09_PRESERVE_PRIOR_SIGNED_STATE')
        argv = ['/usr/bin/bwrap', '--ro-bind', '/', '/', '--dev', '/dev', '--proc', '/proc',
                '--unshare-user', '--unshare-pid', '--unshare-net', '--die-with-parent',
                '--bind', str(ROOT), str(ROOT), '--tmpfs', '/tmp']
        for directory in mounted:
            argv += ['--tmpfs', str(directory)]
        if args.resume_id:
            argv += ['--bind', str(stage), str(STAGE)]
        argv += ['/usr/bin/python3', '-B', str(Path(__file__).resolve()), 'run',
                 '--quote-fixture', str(args.quote_fixture), '--quote-fixture-sha256', args.quote_fixture_sha256]
        if args.desktop_app_receipt is None:
            argv += ['--desktop-app', str(args.desktop_app), '--desktop-app-sha256', args.desktop_app_sha256]
        else:
            argv += ['--desktop-app-receipt', str(args.desktop_app_receipt)]
        if args.resume_id:
            argv += ['--resume-id', args.resume_id, '--verified-replay', str(args.verified_replay),
                     '--retention', str(args.retention)]
            if args.retained_desktop_terms:
                argv += ['--retained-desktop-terms', str(args.retained_desktop_terms),
                         '--retained-desktop-app-receipt', str(args.retained_desktop_app_receipt)]
            if args.retained_peer_fund:
                argv += ['--retained-peer-fund', str(args.retained_peer_fund),
                         '--retained-peer-fund-query', str(args.retained_peer_fund_query),
                         '--retained-bitcoin-clock', str(args.retained_bitcoin_clock)]
            if args.retained_desktop_funding:
                argv += ['--retained-desktop-funding', str(args.retained_desktop_funding),
                         '--retained-core-funding', str(args.retained_core_funding)]
            if args.retained_desktop_claim:
                argv += ['--retained-desktop-claim', str(args.retained_desktop_claim),
                         '--retained-settled-core', str(args.retained_settled_core)]
            if args.retained_claim_observation:
                argv += ['--retained-claim-observation', str(args.retained_claim_observation),
                         '--retained-desktop-claim-app-receipt', str(args.retained_desktop_claim_app_receipt)]
            if args.retained_claim_continuation:
                argv += ['--retained-claim-continuation', str(args.retained_claim_continuation)]
            if args.retained_claim_candidate_observation:
                argv += ['--retained-claim-candidate-observation', str(args.retained_claim_candidate_observation),
                         '--retained-claim-candidate-app-receipt', str(args.retained_claim_candidate_app_receipt)]
        env = {**os.environ, 'CEC_GUI_S09_HOST_NETNS': str(here), 'CEC_LAB_REPOSITORY': str(C)}
        raise SystemExit(supervise_desktop_relay(argv, env, stage))
    devices = {line.partition(':')[0].strip() for line in Path('/proc/net/dev').read_text().splitlines()[2:]}
    need(host > 0 and host != here and devices == {'lo'}, 'GUI_S09_DISTINCT_PRIVATE_NETWORK_NAMESPACE')
    for directory in mounted:
        directory.chmod(0o700)
    args.host_netns = host
    selected = dict(schema='cec-wallet-gui-s09-run-selection-v1',
        controller=pin(Path(__file__).resolve()), desktop_driver=pin(DESKTOP),
        desktop_visible_driver=pin(VISIBLE_DRIVER),
        desktop_application=pin(args.desktop_app) if args.desktop_app_receipt is None else None,
        desktop_build_receipt=str(args.desktop_app_receipt) if args.desktop_app_receipt else None,
        quote_fixture=pin(args.quote_fixture), host_network_namespace=host, network_namespace=here,
        native_manifest=pin(ROOT / 'native/manifest.json'), native_permit=pin(ROOT / 'native/pndr-local-authorization.json'))
    if args.resume_id:
        stopped_pretrade(args)
        args.role_sources = original_role_sources(provenance)
        need(STAGE.samefile(args.physical_stage) and not any(STAGE.iterdir()), 'GUI_S09_RESUME_EVIDENCE_BIND_MOUNT')
        previous = sorted(ROOT.glob('run-selection-pretrade-*.json'))
        selected.update(prior_failure=pin(args.previous_cleanup),
                        prior_selection=pin(previous[-1] if previous else ROOT / 'run-selection.json'),
                        retained_services=pin(args.retention), original_parent=pin(ROOT / 'controller-parent.json'),
                        verified_stopped_replay=pin(args.verified_replay), physical_desktop_stage=str(args.physical_stage),
                        retained_original_role_sources={name: pin(path) for name, path in args.role_sources.items()})
        if args.retained_desktop_terms:
            selected['retained_desktop_terms'] = pin(args.retained_desktop_terms)
            selected['retained_desktop_app'] = args.retained_desktop_app
            selected['retained_desktop_app_receipt'] = pin(args.retained_desktop_app_receipt)
        if args.retained_peer_fund:
            selected['retained_peer_fund'] = pin(args.retained_peer_fund)
            selected['retained_escrow_handoff'] = pin(args.retained_peer_fund.with_name('escrow-handoff.json'))
            selected['retained_peer_fund_query'] = pin(args.retained_peer_fund_query)
            selected['retained_bitcoin_clock'] = pin(args.retained_bitcoin_clock)
        if args.retained_desktop_funding:
            selected['retained_desktop_funding'] = pin(args.retained_desktop_funding)
            selected['retained_core_funding'] = pin(args.retained_core_funding)
        if args.retained_desktop_claim:
            selected['retained_desktop_claim'] = pin(args.retained_desktop_claim)
            selected['retained_settled_core'] = pin(args.retained_settled_core)
        if args.retained_claim_observation:
            stage = args.retained_claim_observation.parent
            selected['retained_claim_observation'] = pin(args.retained_claim_observation)
            selected['retained_claim_observation_journey'] = pin(stage / 'webview-journey/journey.json')
            selected['retained_claim_observation_terminal'] = pin(stage / 'driver-result.json')
            selected['retained_claim_app_receipt'] = pin(args.retained_desktop_claim_app_receipt)
            selected['retained_claim_app'] = args.original_claim_app
        if args.retained_claim_continuation:
            stage = args.retained_claim_continuation.parent.parent
            selected['retained_claim_continuation'] = pin(args.retained_claim_continuation)
            selected['retained_claim_continuation_terminal'] = pin(stage / 'driver-result.json')
            selected['retained_claim_continuation_original'] = pin(stage / 'claim-original.json')
            selected['retained_claim_continuation_proof_trace'] = pin(stage / 'webview-journey/webdriver.log')
        if args.retained_claim_candidate_observation:
            marker = args.retained_claim_candidate_observation
            stage = marker.parent
            selected['retained_claim_candidate_observation'] = pin(marker)
            selected['retained_claim_candidate_marker'] = pin(stage / 'claim-candidate.json')
            selected['retained_claim_candidate_terminal'] = pin(stage / 'driver-result.json')
            selected['retained_claim_candidate_journey'] = pin(stage / 'webview-journey/journey.json')
            selected['retained_claim_candidate_app_receipt'] = pin(args.retained_claim_candidate_app_receipt)
            selected['retained_claim_candidate_app'] = args.original_candidate_app
    filename = f'run-selection-{args.resume_id}.json' if args.resume_id else 'run-selection.json'
    exact(ROOT / filename, base.encoded(selected))
    signal.signal(signal.SIGTERM, lambda *_: signal.raise_signal(signal.SIGINT))
    journey = PretradeResume(args) if args.resume_id else DesktopJourney(args)
    journey.execute()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='action', required=True)
    prepare = commands.add_parser('prepare')
    prepare.add_argument('--roles', type=Path, required=True)
    execute = commands.add_parser('run')
    artifact = execute.add_mutually_exclusive_group(required=True)
    artifact.add_argument('--desktop-app', type=Path)
    artifact.add_argument('--desktop-app-receipt', type=Path)
    execute.add_argument('--desktop-app-sha256')
    execute.add_argument('--quote-fixture', type=Path, required=True)
    execute.add_argument('--quote-fixture-sha256', required=True)
    execute.add_argument('--resume-id')
    execute.add_argument('--verified-replay', type=Path)
    execute.add_argument('--retention', type=Path)
    execute.add_argument('--retained-desktop-terms', type=Path)
    execute.add_argument('--retained-desktop-app-receipt', type=Path)
    execute.add_argument('--retained-peer-fund', type=Path)
    execute.add_argument('--retained-peer-fund-query', type=Path)
    execute.add_argument('--retained-bitcoin-clock', type=Path)
    execute.add_argument('--retained-desktop-funding', type=Path)
    execute.add_argument('--retained-core-funding', type=Path)
    execute.add_argument('--retained-desktop-claim', type=Path)
    execute.add_argument('--retained-settled-core', type=Path)
    execute.add_argument('--retained-claim-observation', type=Path)
    execute.add_argument('--retained-desktop-claim-app-receipt', type=Path)
    execute.add_argument('--retained-claim-continuation', type=Path)
    execute.add_argument('--retained-claim-candidate-observation', type=Path)
    execute.add_argument('--retained-claim-candidate-app-receipt', type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    if args.action == 'prepare':
        need(not os.path.lexists(ROOT), 'GUI_S09_FRESH_NAMED_ROOT')
        args.root = ROOT
        args.plan = args.roles.parent / 'gui-s09-plan.json'
        args.engine_guard_candidate = C / 'artifacts/abci-engine-guard-swaps-s09-candidate-lock.json'
        exact(args.plan, base.encoded(shared.default_plan()))
        shared.prepare(args)
    else:
        need(all(value is not None for value in (args.resume_id, args.verified_replay, args.retention))
             or all(value is None for value in (args.resume_id, args.verified_replay, args.retention)),
             'GUI_S09_EXACT_RESUME_INPUT_GROUP')
        need(args.retained_desktop_terms is None or args.resume_id is not None,
             'GUI_S09_RETAINED_TERMS_REQUIRE_SAME_ROOT_RESUME')
        need((args.retained_desktop_terms is None) == (args.retained_desktop_app_receipt is None),
             'GUI_S09_RETAINED_TERMS_REQUIRE_ORIGINAL_APP_RECEIPT')
        funded = (args.retained_peer_fund, args.retained_peer_fund_query, args.retained_bitcoin_clock)
        need(all(value is None for value in funded)
             or (all(value is not None for value in funded) and args.retained_desktop_terms
                 and args.desktop_app_receipt), 'GUI_S09_EXACT_RETAINED_PEER_FUND_INPUTS')
        need((args.retained_desktop_funding is None and args.retained_core_funding is None)
             or (args.retained_desktop_funding and args.retained_core_funding and args.retained_peer_fund),
             'GUI_S09_EXACT_RETAINED_DESKTOP_BITCOIN_FUND_INPUTS')
        need((args.retained_desktop_claim is None and args.retained_settled_core is None)
             or (args.retained_desktop_claim and args.retained_settled_core and args.retained_desktop_funding),
             'GUI_S09_EXACT_RETAINED_DESKTOP_CEC_CLAIM_INPUTS')
        need((args.retained_claim_observation is None and args.retained_desktop_claim_app_receipt is None)
             or (args.retained_claim_observation and args.retained_desktop_claim_app_receipt
                 and args.retained_desktop_claim and args.desktop_app_receipt),
             'GUI_S09_EXACT_FIRST_PROOF_AFTER_ZERO_WORK_COLD_OBSERVATION')
        need(args.retained_claim_continuation is None or args.retained_claim_observation is not None,
             'GUI_S09_QUERY_ONLY_AFTER_ACTUAL_ORIGINAL_CLAIM_PROOF')
        need((args.retained_claim_candidate_observation is None and args.retained_claim_candidate_app_receipt is None)
             or (args.retained_claim_candidate_observation and args.retained_claim_candidate_app_receipt
                 and args.retained_claim_continuation),
             'GUI_S09_EXACT_CANDIDATE_ONLY_AFTER_ACTUAL_ORIGINAL_PROOF_AND_COLD_QUERY')
        run(args)


if __name__ == '__main__':
    main()
