#!/usr/bin/env python3
"""Run S07 offline pairing with two independent native backend processes.

The host carries only decoded public QR text and the protected saved file.
An empty-filesystem receiver receives no source wallet, credentials or runtime.
The original S06 source wallets and signed history remain unchanged.
"""
from __future__ import annotations

import argparse
import ctypes
import ctypes.util
import importlib.util
import json
import os
from pathlib import Path
import resource
import shutil
import signal
import stat
import subprocess
import tempfile
import time

from PIL import Image
import qrcode


HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('cec_s01b_fixture', HERE/'wallet-w04-w05-s01b.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
SELECTOR = 'wallet_w04_w05_s07_native::isolated_exchange_peer'
MAX_QR = 704
MAX_CARRIER = 75_582_239  # FullWallet outer wire bound in paired_exchange.rs.


def decode_image(path):
    """Decode the PNG from pixels with the installed ZBar QR decoder."""
    name = ctypes.util.find_library('zbar')
    base.need(name, 'installed libzbar required for QR decoding')
    library = ctypes.CDLL(name)
    pointer, integer = ctypes.c_void_p, ctypes.c_int

    def bind(name, result, *args):
        call = getattr(library, 'zbar_' + name)
        call.restype = result
        call.argtypes = args
        return call

    make_scanner = bind('image_scanner_create', pointer)
    free_scanner = bind('image_scanner_destroy', None, pointer)
    make_image = bind('image_create', pointer)
    free_image = bind('image_destroy', None, pointer)
    set_size = bind('image_set_size', None, pointer, ctypes.c_uint, ctypes.c_uint)
    set_format = bind('image_set_format', None, pointer, ctypes.c_ulong)
    set_data = bind('image_set_data', None, pointer, pointer, ctypes.c_ulong, pointer)
    scan = bind('scan_image', integer, pointer, pointer)
    symbol = bind('image_first_symbol', pointer, pointer)
    symbol_type = bind('symbol_get_type', integer, pointer)
    symbol_data = bind('symbol_get_data', pointer, pointer)
    symbol_length = bind('symbol_get_data_length', ctypes.c_uint, pointer)

    with Image.open(path) as png:
        base.need(png.format == 'PNG' and max(png.size) <= 2048, 'bounded QR PNG required')
        gray = png.convert('L')
        data = ctypes.create_string_buffer(gray.tobytes())
    scanner = make_scanner()
    image = make_image()
    try:
        base.need(scanner and image, 'allocate QR decoder')
        set_size(image, *gray.size)
        set_format(image, int.from_bytes(b'Y800', 'little'))
        set_data(image, data, gray.width * gray.height, None)
        base.need(scan(scanner, image) == 1, 'one decoded QR symbol required')
        code = symbol(image)
        base.need(code and symbol_type(code) == 64, 'decoded symbol must be a QR code')
        length = symbol_length(code)
        base.need(0 < length <= MAX_QR, 'decoded QR text size')
        return ctypes.string_at(symbol_data(code), length)
    finally:
        if image:
            free_image(image)
        if scanner:
            free_scanner(scanner)


def qr_scan(source, image, destination):
    raw = read_small(source, MAX_QR)
    base.need(all(33 <= byte <= 126 for byte in raw), 'printable ASCII QR carrier required')
    qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M, box_size=8, border=4)
    qr.add_data(raw, optimize=0)
    qr.make(fit=True)
    qr.make_image(fill_color='black', back_color='white').save(image)
    decoded = decode_image(image)
    base.need(decoded == raw, 'QR image did not roundtrip exact public bytes')
    with destination.open('xb') as target:
        target.write(decoded)


def read_small(path, limit):
    fd = base.pin(path)
    with os.fdopen(fd, 'rb') as data:
        info = os.fstat(data.fileno())
        base.need(0 < info.st_size <= limit, 'bounded private control file required')
        raw = data.read(limit + 1)
        base.need(len(raw) == info.st_size, 'control file changed during read')
        return raw


def private_copy(source, destination):
    """Copy owned fixture bytes without following aliases or touching history."""
    links = {}

    def clone(old, new):
        base.private_dir(old)
        base.private_dir(new, create=True)
        for leaf in old.iterdir():
            target = new/leaf.name
            info = leaf.lstat()
            if stat.S_ISDIR(info.st_mode):
                clone(leaf, target)
                continue
            base.need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                      and info.st_mode & 0o077 == 0,
                      'retained custody must be owner-only ordinary files')
            key = (info.st_dev, info.st_ino)
            if key in links:
                copy, count, expected = links[key]
                os.link(copy, target, follow_symlinks=False)
                links[key] = (copy, count + 1, expected)
                continue
            fd = base.pin(leaf)
            with os.fdopen(fd, 'rb') as incoming, target.open('xb') as outgoing:
                opened = os.fstat(fd)
                base.need((opened.st_dev, opened.st_ino) == key, 'retained custody changed')
                shutil.copyfileobj(incoming, outgoing)
            target.chmod(stat.S_IMODE(info.st_mode))
            if info.st_nlink > 1:
                links[key] = (target, 1, info.st_nlink)

    clone(source, destination)
    base.need(all(count == expected for _, count, expected in links.values()),
              'retained aliases must be internal to the cloned custody')


def courier(source, destination):
    fd = base.pin(source)
    with os.fdopen(fd, 'rb') as incoming, destination.open('xb') as outgoing:
        info = os.fstat(incoming.fileno())
        base.need(0 < info.st_size <= MAX_CARRIER, 'protected carrier size')
        shutil.copyfileobj(incoming, outgoing)
        base.need(outgoing.tell() == info.st_size, 'carrier changed during transfer')


class Peer:
    def __init__(self, harness, phase, kind, state, port, log, runtime=None):
        self.log = log
        self.process = None
        self.held = []
        self.files = {}
        self.state = state
        self.port = port
        self.harness = harness
        self.phase = phase
        self.kind = kind
        self.receiver = phase in ('receive', 'reconcile', 'reopen-full', 'reopen-unadmitted')
        self.mount = Path('/receiver') if self.receiver else base.ROOT/'retained'/('b' if kind == 'full' else 'v')
        self.logical = self.mount/'wallet' if self.receiver else self.mount
        self.env = {
            'CEC_S07_PHASE': phase, 'CEC_S07_KIND': kind,
            'CEC_S07_WALLET': str(self.logical),
            'CEC_S07_HOST_PID': str(os.getpid()),
            'CEC_S07_HOST_NET_NS': str(os.stat('/proc/self/ns/net').st_ino),
            'HOME': '/scratch', 'TMPDIR': '/tmp', 'LANG': 'C', 'LC_ALL': 'C',
            'RUST_TEST_THREADS': '1', 'RAYON_NUM_THREADS': '1',
        }
        self.reading_s06 = not self.receiver and kind == 'view'
        if self.receiver:
            self.env['CEC_S07_DENIED'] = json.dumps([
                str(harness.retained/'retained/v'), str(harness.retained/'retained/b'),
                str(base.ROOT/'retained/v'), str(base.ROOT/'retained/b'),
                str(harness.runtime), str(base.ROOT/'s06-credentials'),
                str(base.ROOT/'native'), str(base.ROOT/'p'), str(base.ROOT/'w'),
                str(base.C/'crates/cec-wallet/src/lib.rs'),
                str(harness.output/'state'/kind/'source'),
                str(harness.output/'ports'/kind/'source'),
                str(harness.secrets/kind/'source'),
            ])
        try:
            self.start(runtime)
        finally:
            for fd in self.held:
                os.close(fd)

    def file(self, source, destination, private=False):
        base.need(destination not in self.files, 'unique descriptor mount required')
        fd = base.pin(source)
        self.held.append(fd)
        if private:
            info = os.fstat(fd)
            base.private_dir(source.parent)
            base.need(info.st_uid == os.getuid() and info.st_nlink == 1
                      and stat.S_IMODE(info.st_mode) == 0o600, 'private pinned file required')
        self.files[destination] = fd

    def start(self, runtime):
        h = self.harness
        libraries = h.libraries.copy()
        for path, destination in h.executables.items():
            self.file(path, destination)
        for role, destination, variable in (
            ('archive', '/check-helper', 'CEC_S07_ARCHIVE_SHA256'),
            ('view_crypto', '/view-crypto', 'CEC_S07_VIEW_CRYPTO_SHA256'),
            ('view_scopes', '/view-scopes', 'CEC_S07_VIEW_SCOPES_SHA256'),
        ):
            path, digest = h.roles[role]
            self.file(path, destination)
            self.env[variable] = digest
        if self.reading_s06:
            self.file(h.role_manifest, '/source-roles')
            self.env['CEC_S01B_ROLES'] = '/source-roles'
            for role in h.view_roles:
                path, _ = h.roles[role]
                if str(path) not in self.files:
                    self.file(path, str(path))
                libraries |= h.view_libraries[role]
            for relative in ('clock', 'provider-setup-plan-p', 'p/enrollment', 'p/own-receive-enrollment',
                             'p/writer-context', 'p/own-receive-original', 'p/sender-original',
                             'native/pndr-local-authorization.json', 'native/history-trust',
                             'native/public/engine-genesis.json'):
                self.file(runtime/relative, str(base.ROOT/relative), True)
            for dirname in ('native/profile', 'native/public/blocks'):
                folder = runtime/dirname
                base.private_dir(folder)
                for source in sorted(folder.iterdir()):
                    self.file(source, str(base.ROOT/dirname/source.name))
        if not self.receiver and self.kind == 'full':
            self.file(h.runtime/'s06-credentials/b-local', '/inputs/password', True)
        for destination, source in sorted(libraries.items()):
            self.file(source, destination)

        command = [str(h.launcher), '--unshare-all', '--die-with-parent', '--new-session',
                   '--cap-drop', 'ALL', '--clearenv', '--tmpfs', '/', '--proc', '/proc',
                   '--dev', '/dev', '--size', str(160*1024*1024), '--tmpfs', '/tmp',
                   '--size', str(160*1024*1024), '--tmpfs', '/scratch', '--chmod', '0700', '/scratch']
        logical_paths = (*map(Path, self.files), self.mount/'child', Path('/port/child'),
                         Path('/local-secret/child'))
        directories = {str(p) for destination in logical_paths for p in destination.parents
                       if str(p) != '/'}
        for directory in sorted(directories, key=lambda p: (p.count('/'), p)):
            command += ['--perms', '0700', '--dir', directory]
        for destination, fd in self.files.items():
            command += ['--ro-bind-fd', str(fd), destination]
        secret = h.secrets/self.kind/('receiver' if self.receiver else 'source')
        for source, destination in ((self.state, str(self.mount)), (self.port, '/port'),
                                    (secret, '/local-secret')):
            base.private_dir(source)
            fd = os.open(source, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            self.held.append(fd)
            command += ['--bind-fd', str(fd), destination]
        for key, value in self.env.items():
            command += ['--setenv', key, value]
        command += ['--chmod', '0700', '/', '--remount-ro', '/', '--chdir', '/scratch', '--',
                    '/check', '--exact', SELECTOR, '--ignored', '--nocapture', '--test-threads=1']
        with self.log.open('xb') as log:
            self.process = subprocess.Popen(command, env={}, stdin=subprocess.PIPE, stdout=log,
                                            stderr=subprocess.STDOUT, pass_fds=tuple(self.held),
                                            start_new_session=True)

    def wait_file(self, name):
        result = self.port/name
        while not result.is_file():
            self.harness.check_time()
            base.need(self.log.stat().st_size <= 1024*1024, 'private diagnostic limit')
            base.need(self.process.poll() is None, f'peer ended before {name}; see {self.log}')
            time.sleep(0.025)
        return result

    def advance(self):
        self.process.stdin.write(b'go\n')
        self.process.stdin.flush()

    def finish(self):
        self.process.stdin.close()
        while (code := self.process.poll()) is None:
            self.harness.check_time()
            base.need(self.log.stat().st_size <= 1024*1024, 'private diagnostic limit')
            time.sleep(0.025)
        log = read_small(self.log, 1024*1024)
        marker = f'S07_PEER_PASS phase={self.phase} kind={self.kind}'.encode()
        lines = [line.removeprefix(f'test {SELECTOR} ... '.encode()) for line in log.splitlines()]
        base.need(code == 0 and lines.count(marker) == 1 and b'1 passed; 0 failed; 0 ignored' in log,
                  f'isolated peer failed; private diagnostic at {self.log}')

    def stop(self):
        if self.process is None:
            return
        if self.process.poll() is None:
            os.killpg(self.process.pid, signal.SIGKILL)
            self.process.wait(timeout=30)
        if not self.process.stdin.closed:
            self.process.stdin.close()


class Harness:
    view_roles = ('helper', 'archive', 'view_crypto', 'view_scopes')

    def __init__(self, args):
        self.deadline = time.monotonic() + args.seconds
        self.output = args.output
        self.retained = base.C/'.local/s06-build/fresh-01'
        self.role_manifest = self.retained.parent/'roles-02.json'
        self.launcher = Path('/usr/bin/bwrap').resolve(strict=True)
        self.peers = []
        base.need(base.C == base.EXPECTED_C, 'run from retained feature checkout')
        base.private_dir(self.retained)
        selection = json.loads(read_small(self.retained/'s06-source-selection.json', 4096))
        base.need(base.sha(self.role_manifest) == selection['roles_sha256'], 'exact retained S06 role receipt')
        self.runtime = Path(selection['runtime'])
        base.need(self.runtime.parent == Path('/dev/shm')
                  and self.runtime.name.startswith('cec-s01b-runtime-'), 'retained S06 tmpfs required')
        base.private_dir(self.runtime)
        info = self.runtime.stat()
        base.need([info.st_dev, info.st_ino] == selection['runtime_identity']
                  and info.st_dev == Path('/dev/shm').stat().st_dev, 'retained S06 tmpfs binding changed')
        roles = json.loads(read_small(self.role_manifest, 262144))
        base.need(roles['schema'] == 'cec-wallet-w04-w05-s01b-artifacts-v1'
                  and set(roles['roles']) == base.ROLES, 'S06 retained roles shape')
        self.roles = {role: (Path(row['path']), row['sha256_hex']) for role, row in roles['roles'].items()}
        expected_archive = 'ce4eb734861a4057f600051e77eeb25e395a5e1d8453445338ce00cc68c36b82'
        base.need(self.roles['archive'][1] == expected_archive, 'S06 independently pinned original archive checker')
        for role in self.view_roles:
            path, digest = self.roles[role]
            base.need(path.resolve(strict=True) == path and path.name == digest and base.sha(path) == digest,
                      'retained executable provenance changed')
        base.need(args.wallet_test.resolve(strict=True) == args.wallet_test
                  and args.wallet_test.name == base.sha(args.wallet_test), 'immutable S07 caller required')
        self.executables = {
            args.wallet_test: '/check',
            self.launcher: '/usr/bin/bwrap',
            Path('/usr/bin/ldd').resolve(strict=True): '/usr/bin/ldd',
            Path('/bin/bash').resolve(strict=True): '/bin/bash',
        }
        self.libraries = {}
        for path, destination in self.executables.items():
            if destination != '/check':
                info = path.stat()
                base.need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_mode & 0o022 == 0,
                          'trusted root-owned execution runtime required')
            if destination != '/usr/bin/ldd':
                self.libraries |= base.libraries(path)
        self.view_libraries = {role: base.libraries(self.roles[role][0]) for role in self.view_roles}
        for role in ('archive', 'view_crypto', 'view_scopes'):
            self.libraries |= self.view_libraries[role]
        parent = base.C/'.local'
        base.need(self.output.parent == parent and self.output.name.startswith('s07-'),
                  'new private output under the retained feature checkout required')
        base.private_dir(self.output, create=True)
        for name in ('state', 'ports', 'images', 'logs'):
            base.private_dir(self.output/name, create=True)
        self.secrets = Path(tempfile.mkdtemp(prefix='cec-s07-private-', dir='/dev/shm'))
        base.private_dir(self.secrets)
        with (self.output/'run.json').open('x') as record:
            json.dump({'secret_mount': str(self.secrets),
                       'wallet_test_sha256': args.wallet_test.name,
                       'helpers': {name: self.roles[name][1] for name in self.view_roles}}, record)

    def check_time(self):
        left = self.deadline - time.monotonic()
        base.need(left > 0, 'S07 bounded journey deadline expired')
        return left

    def peer(self, phase, kind, state, port):
        peer = Peer(self, phase, kind, state, port, self.output/'logs'/f'{kind}-{phase}.log',
                    runtime=self.runtime)
        self.peers.append(peer)
        return peer

    def journey(self, kind):
        state = self.output/'state'/kind
        ports = self.output/'ports'/kind
        secret = self.secrets/kind
        for directory in (state, ports, ports/'source', ports/'receiver', state/'receiver',
                          secret, secret/'source', secret/'receiver'):
            base.private_dir(directory, create=True)
        source = self.retained/'retained'/('b' if kind == 'full' else 'v')
        private_copy(source, state/'source')
        sender, receiver = ports/'source', ports/'receiver'
        incoming = self.peer('receive', kind, state/'receiver', receiver)
        request = incoming.wait_file('request.qr')
        qr_scan(request, self.output/'images'/f'{kind}-request.png', sender/'request.scan')
        self.peer('send', kind, state/'source', sender).finish()
        carrier = sender/'published.cec'
        digest = base.sha(carrier)
        qr_scan(sender/'confirmation.qr', self.output/'images'/f'{kind}-confirmation.png',
                receiver/'confirmation.scan')
        courier(carrier, receiver/'offer.cec')
        incoming.advance()
        incoming.finish()
        if kind == 'spend':
            carrier.rename(ports/'published.first.cec')
            self.peer('resend', kind, state/'source', sender).finish()
            base.need(base.sha(carrier) == digest
                      and read_small(sender/'confirmation.qr', MAX_QR)
                      == read_small(sender/'confirmation.resend.qr', MAX_QR), 'exact retained sender resend')
            qr_scan(sender/'confirmation.resend.qr', self.output/'images'/f'{kind}-resend.png',
                    receiver/'confirmation.resend.scan')
            (receiver/'offer.cec').rename(ports/'offer.first.cec')
            courier(carrier, receiver/'offer.cec')
            self.peer('reconcile', kind, state/'receiver', receiver).finish()
            self.peer('reopen-unadmitted', kind, state/'receiver', receiver).finish()
        if kind == 'full':
            (receiver/'offer.cec').rename(ports/'offer.first.cec')
            self.peer('reopen-full', kind, state/'receiver', receiver).finish()
        print(f'S07_JOURNEY_PASS kind={kind} sha256={digest}', flush=True)

    def run(self, kinds):
        try:
            for kind in ('spend', 'view', 'full'):
                if kind in kinds:
                    self.journey(kind)
        finally:
            for peer in reversed(self.peers):
                peer.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--wallet-test', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--seconds', type=int, default=600)
    parser.add_argument('--kind', choices=('spend', 'view', 'full'), action='append',
                        help='run only this payload kind; repeat to select multiple kinds')
    args = parser.parse_args()
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    base.need(60 <= args.seconds <= 900, 'S07 deadline must be 60 to 900 seconds')
    Harness(args).run(args.kind or ('spend', 'view', 'full'))


if __name__ == '__main__':
    main()
