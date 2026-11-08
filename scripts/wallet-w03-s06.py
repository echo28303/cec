#!/usr/bin/env python3
"""Narrow service-free S06 package-only importer isolation.

The trusted caller selects the checker binary and archive helper, never package
data. Only the package, independent identity/intended/approval records, these
executables and individually pinned runtime libraries enter the mount namespace.
No source directory, host /proc, socket, network or original credential is mounted.
A new PID-namespace procfs supports the pinned helper's descriptor-only exec.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess

C = Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w03/cec')
ROOT = C/'.local/w03-s06'
IDENTITY = Path('/home/echo/.local/state/cec-w03-s06-20261107/keys/package-age-identity')
BWRAP = Path('/usr/bin/bwrap')
SELECTOR = 'wallet_recovery_package::witness::isolated_import'


def need(condition, message):
    if not condition:
        raise ValueError(message)


def private_directory(path):
    need(path.resolve(strict=True) == path, 'canonical private directory required')
    info = path.stat()
    need(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
         and stat.S_IMODE(info.st_mode) == 0o700, 'owned mode0700 directory required')


def pin(path, destination, private=False):
    need(path.is_absolute() and path.resolve(strict=True) == path, 'canonical file required')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode), 'individual regular file required')
        if private:
            private_directory(path.parent)
            need(info.st_uid == os.getuid() and info.st_nlink == 1
                 and stat.S_IMODE(info.st_mode) == 0o600, 'owned single-link mode0600 input required')
        h = hashlib.sha256()
        while raw := os.read(fd, 1024*1024):
            h.update(raw)
        os.lseek(fd, 0, os.SEEK_SET)
        return fd, dict(source=str(path), destination=destination, sha256=h.hexdigest(), bytes=info.st_size)
    except BaseException:
        os.close(fd)
        raise


def runtime_libraries(program):
    result = subprocess.run(['/usr/bin/ldd', str(program)], env={'LANG':'C','LC_ALL':'C'},
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, check=True)
    need(len(result.stdout) <= 65536, 'library inventory overflow')
    libraries = {}
    for line in result.stdout.decode().splitlines():
        if 'linux-vdso' in line:
            continue
        match = re.search(r'(?:=>\s+)?(/[^\s]+)\s+\(', line)
        need(match is not None and 'not found' not in line, 'unresolved runtime library')
        destination = match.group(1)
        source = Path(destination).resolve(strict=True)
        need(str(source).startswith('/usr/lib/') and source.stat().st_uid == 0
             and source.stat().st_mode & 0o022 == 0, 'root-owned runtime library required')
        libraries[destination] = source
    need(libraries, 'dynamic runtime library inventory required')
    return libraries


def save_new(path, value):
    private_directory(path.parent)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as output:
        json.dump(value, output, sort_keys=True)
        output.write('\n'); output.flush(); os.fsync(output.fileno())


def isolated_import(args):
    need(Path(__file__).resolve().parents[1] == C, 'exact retained W03 checkout required')
    private_directory(ROOT)
    scratch = ROOT/'isolated-import'
    need(not os.path.lexists(scratch), 'fresh isolated scratch required')
    scratch.mkdir(mode=0o700)
    private_directory(scratch)
    held = []; rows = []
    try:
        bwrap_fd, launcher = pin(BWRAP, '/unused-bwrap')
        held.append(bwrap_fd)
        launch_info = os.fstat(bwrap_fd)
        need(launch_info.st_uid == 0 and launch_info.st_mode & 0o022 == 0, 'trusted system bwrap required')
        inputs = [(args.binary, '/check', False), (args.worker, '/check-helper', False),
                  (ROOT/'recovery.cecrp','/inputs/package',True), (IDENTITY,'/inputs/identity',True),
                  (ROOT/'intended.json','/inputs/intended',True), (ROOT/'approval.json','/inputs/approval',True)]
        destinations = set()
        for path, destination, private in inputs:
            fd, row = pin(path, destination, private)
            held.append(fd); rows.append((fd,row)); destinations.add(destination)
        need(rows[0][1]['sha256'] == args.binary_sha256 and rows[1][1]['sha256'] == args.worker_sha256,
             'independent executable pin mismatch')
        libraries = runtime_libraries(args.binary) | runtime_libraries(args.worker)
        for destination, source in sorted(libraries.items()):
            need(destination not in destinations, 'duplicate runtime destination')
            fd,row = pin(source,destination)
            held.append(fd); rows.append((fd,row)); destinations.add(destination)
        scratch_fd=os.open(scratch,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC|os.O_NOFOLLOW)
        held.append(scratch_fd)
        command=[str(BWRAP),'--unshare-user','--unshare-pid','--unshare-net','--unshare-ipc','--unshare-uts',
                 '--die-with-parent','--new-session','--cap-drop','ALL','--clearenv',
                 '--proc','/proc',
                 '--dev-bind','/dev/null','/dev/null','--dev-bind','/dev/urandom','/dev/urandom',
                 '--remount-ro','/dev/urandom']
        directories={str(p) for _,row in rows for p in Path(row['destination']).parents if str(p)!='/'}
        directories.update(str(p) for p in ROOT.parents if str(p)!='/')
        directories.add(str(ROOT))
        for directory in sorted(directories,key=lambda p:(p.count('/'),p)):
            command += ['--perms','0700','--dir',directory]
        for fd,row in rows:
            command += ['--ro-bind-fd',str(fd),row['destination']]
        command += ['--bind-fd',str(scratch_fd),str(ROOT),'--chmod','0700','/',
                    '--remount-ro','/proc','--remount-ro','/','--chdir',str(ROOT),
                    '--setenv','HOME',str(ROOT),'--setenv','TMPDIR',str(ROOT),
                    '--setenv','LANG','C','--setenv','LC_ALL','C',
                    '--setenv','RAYON_NUM_THREADS','1',
                    '--setenv','CEC_W03_S06_ISOLATED','1',
                    '--setenv','CEC_W03_S06_HOST_PID',str(os.getpid()),
                    '--setenv','CEC_W03_S06_WORKER','/check-helper',
                    '--setenv','CEC_W03_S06_WORKER_SHA256',args.worker_sha256,
                    '--','/check','--exact',SELECTOR,'--ignored','--test-threads=1','--nocapture']
        # The selected mount FDs are the only inherited descriptors. bwrap closes
        # them before exec, and the isolated Rust test independently checks this.
        current=BWRAP.stat()
        need((current.st_dev,current.st_ino,current.st_mtime_ns,current.st_size)==
             (launch_info.st_dev,launch_info.st_ino,launch_info.st_mtime_ns,launch_info.st_size), 'launcher changed')
        process=subprocess.Popen(command,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                                 env={},close_fds=True,pass_fds=tuple(fd for fd in held if fd!=bwrap_fd),start_new_session=True)
        try:
            stdout,stderr=process.communicate(timeout=600)
        except BaseException:
            os.killpg(process.pid,signal.SIGKILL); process.communicate(); raise
        need(len(stdout)<=1024*1024 and len(stderr)<=1024*1024,'bounded checker output exceeded')
        save_new(ROOT/'isolation-result.json',dict(schema='cec-w03-s06-isolation-v1',bwrap=launcher,
            selected_files=[row for _,row in rows],exit_code=process.returncode,network_namespace=True,
            host_proc_mounted=False,source_directories_mounted=False,read_write_root=str(scratch),
            stdout=stdout.decode(errors='replace'),stderr=stderr.decode(errors='replace')))
        need(process.returncode==0,'isolated import failed; private isolation-result.json retains diagnostics')
        result=json.loads((scratch/'import-result.json').read_bytes())
        need(result.get('status')=='PASS' and result.get('accounts')==2 and result.get('activation_outputs')==0,
             'isolated result incomplete')
        need(sorted(p.name for p in scratch.iterdir())==['import-result.json'],'unexpected retained import output')
        print('PASS separate package-only import; source, financial stores, host processes and network denied')
    finally:
        for fd in held:
            os.close(fd)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation',choices=['isolated-import'])
    parser.add_argument('--binary',type=Path,required=True)
    parser.add_argument('--binary-sha256',required=True)
    parser.add_argument('--worker',type=Path,required=True)
    parser.add_argument('--worker-sha256',required=True)
    args=parser.parse_args()
    for value in [args.binary_sha256,args.worker_sha256]:
        need(re.fullmatch('[0-9a-f]{64}',value) is not None,'SHA256 pin must be lowercase hex')
    isolated_import(args)


if __name__=='__main__':
    main()
