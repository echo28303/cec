#!/usr/bin/env python3
"""Scoped launcher for the formal crypto freeze's unchanged zero-swap criterion.

Only the named public offline generation/export/freeze commands are accepted.
This is optional for ordinary development. It changes no global settings and
sets no CPU affinity or memory ceiling. The caller budgets compiler concurrency.
Command records/logs are captured separately by the qualification caller.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parents[2]
ENV_NAMES = {'RUSTUP_TOOLCHAIN', 'CARGO_BUILD_JOBS', 'RAYON_NUM_THREADS',
             'CARGO_TARGET_DIR', 'CEC_PUBLIC_VECTOR_DIR', 'CLANG_PATH',
             'CARGO_HOME', 'RUSTUP_HOME'}
STAGES = {'native-vectors', 'profile-facts', 'vector-slices',
          'independent-encoding', 'vk-prepare', 'vk-export',
          'freeze-input-rejection', 'freeze'}
FREEZE_OPTIONS = {'facts', 'vectors', 'key', 'exporter-source',
                  'compatibility-report', 'native-record', 'export-record',
                  'facts-record', 'encoding-record', 'native-binary',
                  'facts-binary', 'exporter-binary', 'exporter-prepare-record'}


def require(ok, code):
    if not ok:
        raise ValueError(code)


def local_path(value):
    path = Path(value)
    path = (ROOT / path).resolve()
    require(path.is_relative_to(ROOT / '.local') and path != ROOT / '.local',
            'QUALIFICATION_LOCAL_PATH')
    return str(path)


def compiler_environment(entries):
    values = {}
    for entry in entries:
        name, separator, value = entry.partition('=')
        require(separator and name in ENV_NAMES and name not in values
                and 0 < len(value) <= 4096 and not any(c in value for c in '\0\r\n'),
                'QUALIFICATION_ENVIRONMENT')
        if name in {'CARGO_BUILD_JOBS', 'RAYON_NUM_THREADS'}:
            require(re.fullmatch('[1-9][0-9]{0,3}', value), 'COMPILER_CONCURRENCY')
        if name == 'RUSTUP_TOOLCHAIN':
            require(re.fullmatch('[a-zA-Z0-9_.-]{1,100}', value), 'TOOLCHAIN_ENCODING')
        if name == 'CEC_PUBLIC_VECTOR_DIR':
            value = local_path(value)
        if name in {'CARGO_TARGET_DIR', 'CLANG_PATH', 'CARGO_HOME', 'RUSTUP_HOME'}:
            require(Path(value).is_absolute(), 'COMPILER_PATH_ABSOLUTE')
        if name == 'CLANG_PATH':
            require(Path(value).is_file() and os.access(value, os.X_OK),
                    'CLANG_EXECUTABLE_REQUIRED')
        values[name] = value
    return values


def qualification_command(stage, command):
    """Reject shell/general execution and deviations from the freeze recipe."""
    require(stage in STAGES and command, 'QUALIFICATION_STAGE')
    executable = shutil.which(command[0])
    require(executable is not None, 'QUALIFICATION_EXECUTABLE')
    tail = command[1:]
    if stage in {'native-vectors', 'profile-facts', 'vk-export'}:
        require(executable == shutil.which('cargo'), 'QUALIFICATION_CARGO')
        if stage == 'native-vectors':
            expected = ['test', '-p', 'cec-crypto', '--release', '--lib', '--locked',
                        '--offline', 'tests::native_genesis_payment_respend_and_negative_matrix',
                        '--', '--ignored', '--exact', '--nocapture', '--test-threads=1']
            require(tail == expected, 'QUALIFICATION_NATIVE_COMMAND')
        elif stage == 'profile-facts':
            require(tail == ['run', '-p', 'cec-crypto', '--example', 'profile_facts',
                             '--release', '--locked', '--offline'], 'QUALIFICATION_FACTS_COMMAND')
        else:
            require(len(tail) == 9 and tail[:2] == ['run', '--manifest-path']
                    and tail[3:7] == ['--release', '--locked', '--offline', '--'],
                    'QUALIFICATION_EXPORT_COMMAND')
            require(Path(local_path(tail[2])).name == 'Cargo.toml', 'EXPORT_MANIFEST')
            local_path(tail[7])
            local_path(tail[8])
    else:
        require(Path(executable).resolve() == Path(sys.executable).resolve(),
                'QUALIFICATION_PYTHON')
        scripts = {'vector-slices': 'export_native_vectors.py',
                   'independent-encoding': 'verify_public_vectors.py',
                   'vk-prepare': 'prepare_vk_exporter.py',
                   'freeze-input-rejection': 'test_freeze_rejection.py',
                   'freeze': 'freeze_profile.py'}
        require(len(tail) >= 2 and tail[0] == '-B'
                and (ROOT / tail[1]).resolve() == ROOT / 'tools/crypto' / scripts[stage],
                'QUALIFICATION_SCRIPT')
        options = tail[2:]
        if stage == 'freeze':
            require(len(options) == 2 * len(FREEZE_OPTIONS)
                    and set(options[::2]) == {'--' + name for name in FREEZE_OPTIONS},
                    'QUALIFICATION_FREEZE_COMMAND')
        else:
            flag = {'vector-slices': '--vectors', 'independent-encoding': '--vectors',
                    'vk-prepare': '--output', 'freeze-input-rejection': '--input'}[stage]
            require(len(options) == 2 and options[0] == flag, 'QUALIFICATION_TOOL_COMMAND')
            local_path(options[1])
    return [executable, *tail]


def zero_swap_snapshot(cgroup, *, cgroups=Path('/sys/fs/cgroup')):
    require(cgroup.startswith('/') and '..' not in Path(cgroup).parts,
            'QUALIFICATION_CGROUP_PATH')
    base = (cgroups / cgroup.lstrip('/')).resolve(strict=True)
    require(base.is_relative_to(cgroups.resolve(strict=True)), 'QUALIFICATION_CGROUP_PATH')

    def number(name):
        value = (base / name).read_text().strip()
        require(re.fullmatch('0|[1-9][0-9]{0,19}', value), 'SWAP_COUNTER_ENCODING')
        value = int(value)
        require(value <= (1 << 64) - 1, 'SWAP_COUNTER_RANGE')
        return value

    events = {}
    for line in (base / 'memory.swap.events').read_text().splitlines():
        fields = line.split()
        require(len(fields) == 2, 'SWAP_EVENTS_ENCODING')
        name, value = fields
        require(name in {'high', 'max', 'fail'} and name not in events
                and re.fullmatch('0|[1-9][0-9]{0,19}', value), 'SWAP_EVENTS_ENCODING')
        events[name] = int(value)
        require(events[name] <= (1 << 64) - 1, 'SWAP_COUNTER_RANGE')
    require(set(events) == {'high', 'max', 'fail'}, 'SWAP_EVENTS_FIELDS')
    try:
        peak = number('memory.swap.peak')
    except FileNotFoundError:
        peak = None
    return {'max_bytes': number('memory.swap.max'),
            'current_bytes': number('memory.swap.current'),
            'peak_bytes': peak, 'events': events}


def require_zero_swap(observation):
    require(observation['max_bytes'] == 0 and observation['current_bytes'] == 0
            and observation['peak_bytes'] in (None, 0)
            and all(value == 0 for value in observation['events'].values()),
            'QUALIFICATION_ZERO_SWAP_REQUIRED')


def child_environment(values):
    # An explicitly constructed child environment excludes user-manager secrets.
    return {'PATH': os.environ.get('PATH', os.defpath), 'LANG': 'C.UTF-8',
            'HOME': str(Path.home()), **values}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stage', required=True, choices=sorted(STAGES))
    parser.add_argument('--label', required=True)
    parser.add_argument('--timeout', required=True, type=int)
    parser.add_argument('--env', action='append', default=[], metavar='NAME=VALUE')
    parser.add_argument('--inside', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--unit', help=argparse.SUPPRESS)
    parser.add_argument('command', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    require(re.fullmatch('[a-z0-9][a-z0-9-]{0,35}', args.label), 'QUALIFICATION_LABEL')
    require(1 <= args.timeout <= 7200, 'QUALIFICATION_TIMEOUT')
    require(args.inside == (args.unit is not None), 'QUALIFICATION_UNIT_PAIR')
    values = compiler_environment(args.env)
    command = args.command[1:] if args.command[:1] == ['--'] else args.command
    command = qualification_command(args.stage, command)
    require(args.stage != 'native-vectors' or 'CEC_PUBLIC_VECTOR_DIR' in values,
            'PUBLIC_VECTOR_OUTPUT_REQUIRED')
    os.umask(0o077)
    if args.inside:
        require(re.fullmatch(r'cec-crypto-qual-[a-z0-9-]+-[0-9a-f]{8}\.service', args.unit),
                'QUALIFICATION_UNIT')
        group = Path('/proc/self/cgroup').read_text().strip()
        require(group.startswith('0::/') and '\n' not in group
                and group.endswith('/' + args.unit), 'QUALIFICATION_CGROUP_IDENTITY')
        observation = zero_swap_snapshot(group[3:])
        print(json.dumps({'schema': 'cec-zero-swap-command-v1', 'stage': 'before',
                          'unit': args.unit, 'swap': observation}), flush=True)
        require_zero_swap(observation)
        try:
            result = subprocess.run(command, cwd=ROOT, stdin=subprocess.DEVNULL,
                                    env=child_environment(values), check=False)
            code = result.returncode if result.returncode >= 0 else 128 - result.returncode
        except OSError:
            code = 127
        observation = zero_swap_snapshot(group[3:])
        print(json.dumps({'schema': 'cec-zero-swap-command-v1', 'stage': 'after',
                          'exit_code': code, 'swap': observation}), flush=True)
        require_zero_swap(observation)
        return code
    require(not os.environ.get('INVOCATION_ID'), 'DO_NOT_NEST_QUALIFICATION_SERVICE')
    unit = 'cec-crypto-qual-' + args.label + '-' + uuid.uuid4().hex[:8] + '.service'
    argv = ['systemd-run', '--user', '--wait', '--pipe', '--collect', '--quiet',
            '--no-ask-password', '--expand-environment=no',
            '--unit=' + unit, '--working-directory=' + str(ROOT),
            '--property=MemoryAccounting=yes', '--property=MemorySwapMax=0',
            '--property=RuntimeMaxSec=' + str(args.timeout),
            '--property=TimeoutStopSec=10', '--property=KillMode=control-group',
            '--setenv=PATH=' + os.environ.get('PATH', os.defpath), '--setenv=LANG=C.UTF-8',
            sys.executable, '-B', str(Path(__file__).resolve()), '--inside', '--unit', unit,
            '--stage', args.stage, '--label', args.label, '--timeout', str(args.timeout)]
    argv += [item for entry in args.env for item in ['--env', entry]]
    argv += ['--', *command]
    return subprocess.run(argv, cwd=ROOT, stdin=subprocess.DEVNULL, check=False).returncode


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except ValueError as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(2)
