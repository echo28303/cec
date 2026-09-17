#!/usr/bin/env python3
"""Run a bounded local CEC command in a fresh, kernel-enforced zero-swap unit.

Only selected non-secret build settings are inherited. The inner guard verifies
the effective cgroup control before starting the command and records usage again
after it exits. No global swap, service-manager or host configuration is changed.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parents[1]
ENVIRONMENT = ('PATH', 'LANG', 'LC_ALL', 'CARGO_BUILD_JOBS', 'RAYON_NUM_THREADS',
    'PROPTEST_RNG_SEED', 'GOMAXPROCS', 'CEC_LEDGER_VECTOR_DIR', 'CEC_LAB_REPOSITORY')


def require(ok, code):
    if not ok:
        raise ValueError(code)


def zero_swap_snapshot(cgroup=None, *, cgroups=Path('/sys/fs/cgroup')):
    if cgroup is None:
        raw = Path('/proc/self/cgroup').read_text().strip()
        require(raw.startswith('0::/') and '\n' not in raw, 'UNIFIED_CGROUP_REQUIRED')
        cgroup = raw[3:]
    require(cgroup.startswith('/') and '..' not in Path(cgroup).parts,
            'CGROUP_PATH_INVALID')
    base = (cgroups / cgroup.lstrip('/')).resolve(strict=True)
    require(base.is_relative_to(cgroups.resolve(strict=True)), 'CGROUP_PATH_INVALID')
    maximum = (base / 'memory.swap.max').read_text().strip()
    current = (base / 'memory.swap.current').read_text().strip()
    require(maximum == '0', 'CEC_SWAP_MUST_BE_DISABLED')
    require(current == '0', 'CEC_SWAP_USAGE_MUST_BE_ZERO')
    events = {}
    for line in (base / 'memory.swap.events').read_text().splitlines():
        key, number = line.split()
        require(key in ('high', 'max', 'fail') and key not in events
                and re.fullmatch(r'0|[1-9][0-9]{0,19}', number), 'SWAP_EVENTS_ENCODING')
        events[key] = int(number)
        require(events[key] <= (1 << 64) - 1, 'SWAP_EVENTS_RANGE')
    require(set(events) == {'high', 'max', 'fail'}, 'SWAP_EVENTS_FIELDS')
    peak_path = base / 'memory.swap.peak'
    peak = peak_path.read_text().strip() if peak_path.exists() else None
    require(peak is None or peak == '0', 'CEC_SWAP_PEAK_MUST_BE_ZERO')
    return {'max_bytes': 0, 'current_bytes': 0,
        'peak_bytes': None if peak is None else 0, 'events': events}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--label', required=True)
    parser.add_argument('--timeout', type=int, required=True)
    parser.add_argument('--memory-gib', type=int, default=32)
    parser.add_argument('--cpus', default='2-3')
    parser.add_argument('--inside', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('command', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ['--'] else args.command
    require(re.fullmatch('[a-z0-9][a-z0-9-]{0,47}', args.label) is not None, 'CEC_UNIT_LABEL')
    require(command and 1 <= args.timeout <= 7200 and 1 <= args.memory_gib <= 64,
            'CEC_COMMAND_BOUNDS')
    require(re.fullmatch(r'[0-9]+(?:-[0-9]+)?(?:,[0-9]+(?:-[0-9]+)?)*', args.cpus),
            'CEC_CPU_ENCODING')
    cpus = set()
    for part in args.cpus.split(','):
        ends = [int(item) for item in part.split('-')]
        require(len(ends) == 1 or ends[0] <= ends[1], 'CEC_CPU_RANGE')
        require(max(ends) < 4096, 'CEC_CPU_RANGE')
        cpus.update(range(ends[0], ends[-1] + 1))
    require(0 < len(cpus) <= 12 and cpus <= os.sched_getaffinity(0), 'CEC_CPU_BUDGET')
    memory = args.memory_gib * 1024**3
    physical = os.sysconf('SC_PHYS_PAGES') * os.sysconf('SC_PAGE_SIZE')
    require(memory <= physical - 16 * 1024**3, 'CEC_HOST_RAM_HEADROOM')
    meminfo = Path('/proc/meminfo').read_text()
    require(len(meminfo) <= 16384, 'CEC_MEMINFO_BOUND')
    available = re.findall(r'^MemAvailable:\s+([0-9]+) kB$', meminfo, re.MULTILINE)
    require(len(available) == 1 and memory + 16 * 1024**3 <= int(available[0]) * 1024,
            'CEC_AVAILABLE_RAM_HEADROOM')
    if args.inside:
        group = Path('/proc/self/cgroup').read_text().strip()
        require(group.endswith('/cec-ram-' + args.label + '.service'), 'CEC_RAM_UNIT_IDENTITY')
        before = zero_swap_snapshot()
        base = Path('/sys/fs/cgroup') / group[3:].lstrip('/')
        require((base / 'memory.max').read_text().strip() == str(memory), 'CEC_RAM_LIMIT')
        require(os.sched_getaffinity(0) == cpus, 'CEC_CPU_AFFINITY')
        os.umask(0o077)
        print(json.dumps({'schema': 'cec-zero-swap-command-v1', 'stage': 'before',
            'unit': 'cec-ram-' + args.label + '.service', 'memory_max_bytes': memory,
            'cpus': sorted(cpus), 'swap': before}), flush=True)
        result = subprocess.run(command, cwd=ROOT, check=False)
        after = zero_swap_snapshot()
        print(json.dumps({'schema': 'cec-zero-swap-command-v1', 'stage': 'after',
            'exit_code': result.returncode, 'swap': after}), flush=True)
        return result.returncode if result.returncode >= 0 else 128 - result.returncode
    require(not os.environ.get('INVOCATION_ID'), 'DO_NOT_NEST_CEC_SERVICE')
    resolved = shutil.which(command[0])
    require(resolved is not None, 'CEC_EXECUTABLE_NOT_FOUND')
    command[0] = resolved
    label = args.label + '-' + uuid.uuid4().hex[:8]
    require(len(label) <= 48, 'CEC_UNIT_LABEL_LENGTH')
    argv = ['systemd-run', '--user', '--wait', '--pipe', '--collect', '--quiet',
        '--unit=cec-ram-' + label + '.service', '--working-directory=' + str(ROOT),
        '--property=MemoryAccounting=yes', '--property=MemoryMax=' + str(memory),
        '--property=MemorySwapMax=0', '--property=TasksMax=256',
        '--property=CPUQuota=' + str(len(cpus) * 100) + '%',
        '--property=CPUAffinity=' + ' '.join(str(cpu) for cpu in sorted(cpus)),
        '--property=RuntimeMaxSec=' + str(args.timeout), '--property=TimeoutStopSec=10',
        '--property=KillMode=control-group']
    argv.extend('--setenv=' + name for name in ENVIRONMENT if name in os.environ)
    argv += [sys.executable, '-B', str(Path(__file__).resolve()), '--inside', '--label', label,
        '--timeout', str(args.timeout), '--memory-gib', str(args.memory_gib),
        '--cpus', args.cpus, '--', *command]
    return subprocess.run(argv, cwd=ROOT, check=False).returncode


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, IndexError):
        print('CEC_RAM_ONLY_GUARD_FAILED', file=sys.stderr)
        raise SystemExit(1)
