#!/usr/bin/env python3
"""Source-denied inactive S05 import. No source actor or recovery is launched.

All method inputs and diagnostics remain private. GPM uses the selected owned
profile, a Secret-Service-only D-Bus proxy, display, and online provider access.
All imports have a private network namespace; GPM has only a Google-provider CONNECT transport. The child independently checks
source reads, PID/proc and inherited descriptors before opening the saved file.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import tempfile
from wallet_s05_provider_proxy import ProviderProxy

HERE = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location('w03_isolation', HERE/'scripts/wallet-w03-s06.py')
assert _spec and _spec.loader
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)
need, pin, private_directory = base.need, base.pin, base.private_directory
SELECTOR = 'wallet_w04_w05_s05_native::isolated_import'


def path(value):
    p = Path(value)
    need(p.is_absolute() and p.resolve(strict=True) == p, 'canonical absolute path required')
    return p



def run(args):
    for value in (args.binary_sha256, args.worker_sha256):
        need(re.fullmatch('[0-9a-f]{64}', value), 'lowercase SHA256 required')
    private_directory(args.output)
    need(not any(args.output.iterdir()), 'fresh empty private output required')
    need(args.seconds in range(1, 901), 'finite import watchdog required')
    # Save denial assertions separately from package-controlled opening metadata.
    denied = [str(HERE/'crates/cec-wallet/src/lib.rs'), str(args.source)]
    denied += args.deny
    need(all(s.startswith('/') and '\0' not in s for s in denied), 'absolute denied paths required')
    held, rows, trees, devices = [], [], [], []
    proxy = None
    network_proxy = None
    proxy_directory = None
    proxy_ready_fd = None
    process = None
    package_parent_fd = None
    try:
        def add(source, destination, private=False):
            need(source != args.source and args.source not in source.parents, 'source file may not be an importer input')
            fd, row = pin(source, destination, private)
            info = os.fstat(fd)
            row['identity'] = [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns, stat.S_IMODE(info.st_mode), info.st_nlink, info.st_uid]
            held.append(fd); rows.append((fd, row))
            return row
        add(args.binary, '/check')
        add(args.worker, '/check-helper')
        need(rows[0][1]['sha256'] == args.binary_sha256 and rows[1][1]['sha256'] == args.worker_sha256,
             'independently selected executable mismatch')
        for name in ('package', 'plan', 'intended', 'approval'):
            add(getattr(args, name), '/inputs/'+name, True)
        if args.method == 'password':
            need(args.password_file is not None, 'private password file required')
            add(args.password_file, '/inputs/password', True)
        package_parent_fd = os.open(args.package.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        package_parent_identity = os.fstat(package_parent_fd)
        libraries = base.runtime_libraries(args.binary) | base.runtime_libraries(args.worker)
        # The original-factor checker reuses the existing nested worker sandbox.
        # Pin its system launcher and reviewed ldd interpreter as individual files.
        bwrap=Path('/usr/bin/bwrap').resolve(strict=True)
        ldd=Path('/usr/bin/ldd').resolve(strict=True)
        bash=Path('/bin/bash').resolve(strict=True)
        need(ldd.read_bytes().startswith(b'#!/bin/bash\n'),'reviewed ldd interpreter required')
        for program,destination in ((bwrap,'/usr/bin/bwrap'),(ldd,'/usr/bin/ldd'),(bash,'/bin/bash')):
            info=program.stat()
            need(stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_mode & 0o022 == 0,
                 'trusted root-owned checker runtime required')
            add(program,destination)
        libraries |= base.runtime_libraries(bwrap) | base.runtime_libraries(bash)
        env = {'CEC_S05_ISOLATED':'1', 'CEC_S05_METHOD':args.method,
               'CEC_S05_HOST_PID':str(os.getpid()), 'CEC_S05_HOST_NET_NS':str(os.stat('/proc/self/ns/net').st_ino), 'CEC_S05_DENIED':json.dumps(denied),
               'CEC_S05_WORKER':'/check-helper', 'CEC_S05_WORKER_SHA256':args.worker_sha256,
               'CEC_S05_SCRATCH':'/scratch', 'HOME':'/scratch', 'TMPDIR':'/tmp',
               'LANG':'C', 'LC_ALL':'C', 'RAYON_NUM_THREADS':'1'}
        if args.method == 'hardware':
            need(args.hidraw is not None and re.fullmatch('/dev/hidraw[0-9]+', str(args.hidraw)),
                 'one explicitly selected USB HID device required')
            info = args.hidraw.stat()
            need(stat.S_ISCHR(info.st_mode), 'selected HID must be character device')
            devices.append((args.hidraw, str(args.hidraw)))
            trees.append((Path('/sys'), '/sys', False))
            library = Path('/usr/lib/x86_64-linux-gnu/libfido2.so.1').resolve(strict=True)
            need(library.name == 'libfido2.so.1.14.0', 'qualified libfido2 1.14.0 required')
            libraries['/usr/lib/x86_64-linux-gnu/libfido2.so.1'] = library
            libraries[str(library)] = library
            libraries |= base.runtime_libraries(library)
        if args.method in ('hardware', 'passkey'):
            need(args.tty is not None and re.fullmatch('/dev/pts/[0-9]+', str(args.tty)),
                 'explicit private operator terminal required')
            info = args.tty.stat()
            need(stat.S_ISCHR(info.st_mode) and info.st_uid == os.getuid(), 'owned private terminal required')
            devices.append((args.tty, '/dev/tty'))
        if args.method == 'passkey':
            need(args.chrome is not None and args.profile is not None and args.xauthority is not None
                 and args.chrome_sha256 is not None and re.fullmatch('[0-9a-f]{64}',args.chrome_sha256),
                 'reviewed Chrome, owned GPM profile and display authority required')
            private_directory(args.profile)
            need(args.source not in args.profile.parents and args.profile not in args.source.parents,
                 'provider profile must be separate from source custody')
            # Chrome retires SingletonLock on exit but may retain socket/cookie
            # locators. Never delete or reinterpret provider credential data.
            lock = args.profile/'SingletonLock'
            need(not lock.exists() and not lock.is_symlink(),
                 'owned provider profile lock must be retired before import')
            selector = b'--user-data-dir='+str(args.profile).encode()
            for command_file in Path('/proc').glob('[0-9]*/cmdline'):
                try:
                    need(selector not in command_file.read_bytes().split(b'\0'),
                         'owned provider profile still has a live process')
                except (FileNotFoundError, PermissionError, ProcessLookupError):
                    pass
            chrome_row=add(args.chrome,str(args.chrome))
            need(chrome_row['sha256']==args.chrome_sha256,'independent Chrome executable pin mismatch')
            chrome_dir = args.chrome.parent
            need(chrome_dir.name == 'chrome' and args.chrome.name == 'chrome', 'reviewed Chrome directory required')
            trees += [(chrome_dir, str(chrome_dir), False), (args.profile, str(args.profile), True)]
            libraries |= base.runtime_libraries(args.chrome)
            # NSS loads these public modules dynamically, outside ldd's graph.
            # Without the soft token Chrome fatally fails NSS initialization
            # as soon as the isolated provider route establishes TLS.
            for name in ('libsoftokn3.so', 'libfreeblpriv3.so', 'libnssckbi.so'):
                module = Path('/usr/lib/x86_64-linux-gnu')/name
                info = module.stat()
                need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_mode & 0o022 == 0,
                     'trusted root-owned NSS provider module required')
                libraries[str(module)] = module.resolve(strict=True)
                libraries['/lib/x86_64-linux-gnu/'+name] = module.resolve(strict=True)
                libraries |= base.runtime_libraries(module)
            # Public resources only. No host /etc, /run, home, or process tree.
            for public in ('/etc/fonts', '/usr/share/fonts', '/usr/share/fontconfig', '/usr/share/glib-2.0/schemas',
                           '/etc/ssl/certs', '/usr/share/ca-certificates'):
                if Path(public).exists():
                    trees.append((Path(public), public, False))
            for public in ('/etc/resolv.conf', '/etc/hosts', '/etc/nsswitch.conf', '/etc/machine-id'):
                if Path(public).exists():
                    add(Path(public).resolve(strict=True), public)
            add(args.xauthority, '/inputs/xauthority')
            host_display=os.environ.get('DISPLAY','')
            need(re.fullmatch(r':[0-9]+(?:\.[0-9]+)?',host_display), 'host display identity required for denial check')
            env['CEC_S05_HOST_X_DISPLAY']=host_display[1:].split('.')[0]
            display = args.display or ''
            need(re.fullmatch(r':[0-9]+', display) and display != os.environ.get('DISPLAY', '').split('.')[0],
                 'dedicated nested display distinct from host display required')
            need(args.xephyr_pid is not None and args.xephyr_pid > 2, 'owned Xephyr PID required')
            xephyr = Path('/proc')/str(args.xephyr_pid)
            need(xephyr.stat().st_uid == os.getuid() and (xephyr/'exe').resolve(strict=True) == Path('/usr/bin/Xephyr'),
                 'selected nested display must be owned Xephyr')
            xephyr_args = (xephyr/'cmdline').read_bytes().split(b'\0')
            need(display.encode() in xephyr_args and b'-auth' in xephyr_args, 'Xephyr display/auth binding mismatch')
            auth_index = xephyr_args.index(b'-auth')
            need(auth_index+1 < len(xephyr_args) and xephyr_args[auth_index+1] == os.fsencode(args.xauthority),
                 'dedicated Xephyr cookie must match selected authority')
            private_directory(args.xauthority.parent)
            need(stat.S_IMODE(args.xauthority.stat().st_mode) == 0o600 and args.xauthority.stat().st_uid == os.getuid(),
                 'private owned nested-display authority required')
            x_socket = Path('/tmp/.X11-unix')/('X'+display[1:].split('.')[0])
            need(stat.S_ISSOCK(x_socket.stat().st_mode) and x_socket.stat().st_uid == os.getuid(),
                 'owned nested X11 socket required')
            trees.append((x_socket, str(x_socket), True))
            need(args.dbus_address is not None, 'explicit selected provider D-Bus address required')
            need(re.fullmatch(r'unix:path=/run/user/[0-9]+/bus', args.dbus_address), 'local user bus address required')
            # Filtered proxy denies host process-launch/file/portal services.
            proxy_directory = tempfile.TemporaryDirectory(prefix='cec-s05-provider-', dir='/dev/shm')
            proxy_socket = Path(proxy_directory.name)/'bus'
            ready_r, ready_w = os.pipe2(os.O_CLOEXEC)
            proxy_ready_fd = ready_r
            try:
                proxy = subprocess.Popen(['/usr/bin/xdg-dbus-proxy', args.dbus_address, str(proxy_socket),
                    '--filter', '--talk=org.freedesktop.secrets', '--fd='+str(ready_w)],
                    pass_fds=(ready_w,), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                os.close(ready_w); ready_w = -1
                import select
                need(select.select([ready_r], [], [], 10)[0] and os.read(ready_r, 1), 'provider bus proxy readiness failed')
            finally:
                # --fd is a lifetime sentinel as well as readiness notification.
                # Keep the read endpoint until this owned proxy is stopped.
                if ready_w != -1:
                    os.close(ready_w)
            trees.append((proxy_socket, '/provider/bus', True))
            network_socket = Path(proxy_directory.name)/'network'
            network_proxy = ProviderProxy(network_socket)
            trees.append((network_socket, '/provider/network', True))
            env['CEC_S05_PROVIDER_SOCKET']='/provider/network'
            env |= {'CEC_S05_CHROME':str(args.chrome), 'CEC_S05_PROFILE':str(args.profile),
                    'DISPLAY':display, 'XAUTHORITY':'/inputs/xauthority',
                    'HOME':'/tmp/provider-home',
                    'DBUS_SESSION_BUS_ADDRESS':'unix:path=/provider/bus'}
        for destination, source in sorted(libraries.items()):
            add(source, destination)
        scratch = args.output/'output'
        scratch.mkdir(mode=0o700)
        scratch_fd = os.open(scratch, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        held.append(scratch_fd)
        command = ['/usr/bin/bwrap', '--unshare-user', '--unshare-pid', '--unshare-ipc', '--unshare-uts',
                   '--die-with-parent', '--new-session', '--cap-drop', 'ALL', '--clearenv', '--tmpfs', '/',
                   '--proc', '/proc', '--dev', '/dev', '--size', str(256*1024*1024), '--tmpfs', '/tmp',
                   '--size', str(128*1024*1024), '--tmpfs', '/scratch', '--chmod', '0700', '/scratch',
                   '--size', str(128*1024*1024), '--tmpfs', '/dev/shm', '--chmod', '0700', '/dev/shm']
        command += ['--unshare-net']
        directories = {'/inputs', '/output', '/provider'}
        if args.method == 'passkey':
            # Keep ephemeral browser/NSS state in the bounded private /tmp,
            # separate from the recovery checker's empty plaintext workspace.
            directories.add('/tmp/provider-home')
        for destination in [r['destination'] for _, r in rows]+[d for _, d, _ in trees]+[d for _, d in devices]:
            directories |= {str(p) for p in Path(destination).parents if str(p) != '/'}
        for directory in sorted(directories, key=lambda p:(p.count('/'), p)):
            if directory not in ('/dev', '/tmp', '/proc', '/scratch'):
                command += ['--perms', '0700', '--dir', directory]
        for source, destination, writable in trees:
            # Explicit provider/public surfaces; source custody is never a tree mount.
            need(source != args.source and args.source not in source.parents and source not in args.source.parents,
                 'source custody may not enter provider mounts')
            command += ['--bind' if writable else '--ro-bind', str(source), destination]
        # File descriptors overlay tree resources, including the independently
        # pinned Chrome main executable, so a directory cannot replace that pin.
        for fd, row in rows:
            command += ['--ro-bind-fd', str(fd), row['destination']]
        for source, destination in devices:
            command += ['--dev-bind', str(source), destination]
        command += ['--bind-fd', str(scratch_fd), '/output', '--chmod', '0700', '/', '--chdir', '/scratch']
        for key, value in env.items():
            command += ['--setenv', key, value]
        if args.preflight_only:
            need(args.method == 'passkey', 'provider readiness is a passkey-only preflight')
            command += ['--', '/bin/bash', '-c', 'test -S /provider/bus && test -S /provider/network && "$CEC_S05_CHROME" --version']
        else:
            command += ['--', '/check', '--exact', SELECTOR, '--ignored', '--test-threads=1', '--nocapture']
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   env={}, close_fds=True, pass_fds=tuple(held), start_new_session=True)
        try:
            stdout, stderr = process.communicate(timeout=args.seconds)
        except BaseException:
            os.killpg(process.pid, signal.SIGKILL); process.communicate(); raise
        need(len(stdout) <= 1024*1024 and len(stderr) <= 1024*1024, 'bounded private output exceeded')
        result = {'schema':'cec-w04-w05-s05-source-denied-v1', 'method':args.method,
                  'purpose':'provider-readiness' if args.preflight_only else 'inactive-import',
                  'exit_code':process.returncode, 'selected_files':[
                      {'destination':'/inputs/password', 'private_method_input':True} if r['destination']=='/inputs/password' else r
                      for _, r in rows],
                  'host_network_denied':True, 'provider_network':args.method == 'passkey', 'host_proc_mounted':False,
                  'source_mounted':False, 'provider_trees':[d for _, d, _ in trees],
                  'provider_tunnels': dict(network_proxy.provider_tunnels) if network_proxy else {},
                  'refused_provider_hosts': dict(network_proxy.refused_provider_hosts) if network_proxy else {},
                  'stdout':stdout.decode(errors='replace'), 'stderr':stderr.decode(errors='replace')}
        try:
            for fd, row in rows:
                held_info = os.fstat(fd)
                actual = Path(row['source']).lstat()
                identity = lambda m: [m.st_dev, m.st_ino, m.st_size, m.st_mtime_ns, m.st_ctime_ns, stat.S_IMODE(m.st_mode), m.st_nlink, m.st_uid]
                need(identity(held_info) == row['identity'] == identity(actual), 'selected saved input identity changed')
                if row['destination'] in ('/inputs/package', '/inputs/plan', '/inputs/intended', '/inputs/approval'):
                    h=hashlib.sha256(); offset=0
                    while chunk := os.pread(fd, 1024*1024, offset):
                        h.update(chunk); offset += len(chunk)
                    need(h.hexdigest() == row['sha256'], 'selected saved input contents changed')
                    os.fsync(fd)
            parent_now=args.package.parent.stat()
            need((parent_now.st_dev,parent_now.st_ino)==(package_parent_identity.st_dev,package_parent_identity.st_ino), 'saved package parent replaced')
            os.fsync(package_parent_fd)
            result['saved_identity_and_durability_rechecked']=True
        except (OSError, ValueError) as error:
            result['saved_identity_and_durability_rechecked']=False
            result['postcheck_refusal']=str(error)
        base.save_new(args.output/'result.json', result)
        need(result['saved_identity_and_durability_rechecked'], 'saved input identity/durability refusal')
        need(process.returncode == 0, 'source-denied import failed; private result.json retains diagnostics')
        if args.preflight_only:
            need(not any(scratch.iterdir()), 'provider preflight produced unexpected private outputs')
            print('PASS source-denied provider environment readiness; no credential ceremony or import')
            return
        imported = json.loads((scratch/'import-result.json').read_bytes())
        need(imported['status'] == 'INACTIVE_IMPORT' and imported['activation_outputs'] == 0
             and imported['accounts'] >= 1 and imported['later_accounts'] == 'Unknown', 'inactive import result incomplete')
        need(sorted(p.name for p in scratch.iterdir()) == ['import-result.json'], 'unexpected import outputs')
        print('PASS source-denied inactive saved-file import method='+args.method)
    finally:
        if network_proxy is not None:
            network_proxy.close()
        if proxy is not None:
            proxy.terminate()
            try:
                proxy.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proxy.kill(); proxy.wait()
        if proxy_ready_fd is not None:
            os.close(proxy_ready_fd)
        if proxy_directory is not None:
            proxy_directory.cleanup()
        if package_parent_fd is not None:
            os.close(package_parent_fd)
        for fd in held:
            os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ('binary', 'worker', 'package', 'plan', 'intended', 'approval', 'source', 'output'):
        parser.add_argument('--'+option, type=path, required=True)
    parser.add_argument('--binary-sha256', required=True)
    parser.add_argument('--worker-sha256', required=True)
    parser.add_argument('--chrome-sha256')
    parser.add_argument('--method', choices=('password', 'passkey', 'hardware'), required=True)
    parser.add_argument('--seconds', type=int, default=600)
    parser.add_argument('--preflight-only', action='store_true', help='check provider runtime mounts without a credential ceremony or import')
    parser.add_argument('--deny', action='append', default=[])
    for option in ('password-file', 'tty', 'hidraw', 'chrome', 'profile', 'xauthority'):
        parser.add_argument('--'+option, type=path)
    parser.add_argument('--dbus-address')
    parser.add_argument('--display', help='dedicated Xephyr display, never the host display')
    parser.add_argument('--xephyr-pid', type=int)
    run(parser.parse_args())


if __name__ == '__main__':
    main()
