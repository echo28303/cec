#!/usr/bin/env python3
"""Observe one owned local run. Scans are estimates, never disk reservations.

No payloads, command lines or environment are collected. Hard links count once.
Use this beside the run's watchdog; this observer never signals another process.
"""
import argparse
import json
import os
from pathlib import Path
import stat
import time


def category(path):
    name = path.name
    parts = path.parts
    database = any(p in ('db', 'rocksdb') or p.startswith(('db-', 'rocksdb-')) for p in parts)
    if name.endswith(('.sst', '.ldb')):
        return 'sst'
    if name.endswith('.log') and database:
        return 'wal'
    if 'journal' in name or any(p.startswith('cec-continuity') for p in parts):
        return 'journal'
    if name.startswith(('.publication-', '.tmp')) or name.endswith('.tmp'):
        return 'temporary'
    if any('snapshot' in p or 'export' in p for p in parts):
        return 'snapshot_export'
    if database:
        return 'db_other'
    if 'owner' in parts or 'claimant' in parts:
        return 'private_owner'
    if 'financial-history' in parts:
        return 'private_financial_history'
    if 'native-public-ledger-v2' in parts:
        return 'public_native_pages'
    if 'custody' in parts or any(p.startswith('identity-') for p in parts):
        return 'private_custody'
    if 'public' in parts:
        return 'public_native_pages'
    if 'proof-profile' in parts:
        return 'proof_material'
    return 'other'


def storage(roots, excluded=()):
    seen = set()
    totals = dict(logical_bytes=0, allocated_bytes=0, inodes=0, files=0,
                  racing_paths=0, unreadable_paths=0, symlinks=0)
    classes = {}
    for root in roots:
        pending = [root]
        while pending:
            path = pending.pop()
            if path in excluded:
                continue
            try:
                meta = path.lstat()
                identity = (meta.st_dev, meta.st_ino)
                if identity in seen:
                    continue
                seen.add(identity)
                if stat.S_ISLNK(meta.st_mode):
                    totals['symlinks'] += 1
                    continue
                totals['inodes'] += 1
                allocated = meta.st_blocks * 512
                totals['allocated_bytes'] += allocated
                if stat.S_ISDIR(meta.st_mode):
                    with os.scandir(path) as entries:
                        pending.extend(Path(entry.path) for entry in entries)
                elif stat.S_ISREG(meta.st_mode):
                    totals['files'] += 1
                    totals['logical_bytes'] += meta.st_size
                    key = category(path)
                    row = classes.setdefault(key, dict(logical_bytes=0, allocated_bytes=0, files=0))
                    row['logical_bytes'] += meta.st_size
                    row['allocated_bytes'] += allocated
                    row['files'] += 1
            except FileNotFoundError:
                totals['racing_paths'] += 1
            except PermissionError:
                totals['unreadable_paths'] += 1
    return dict(totals, categories=classes)


def process_group(root_pid, known=None):
    # Follow parentage as well as the original PID. Native helpers can own
    # separate process groups; previously observed descendants remain selected
    # after reparenting, bound to the kernel start time rather than PID alone.
    known = known or {}
    inventory = {}
    for path in Path('/proc').iterdir():
        if not path.name.isdigit():
            continue
        try:
            raw = (path / 'stat').read_text()
            fields = raw[raw.rfind(')') + 2:].split()
            identity = (int(path.name), int(fields[19]))
            inventory[identity] = (path, fields)
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
    selected = set(known) & inventory.keys()
    root_identities = [identity for identity in inventory if identity[0] == root_pid]
    if not any(identity[0] == root_pid for identity in known):
        selected.update(root_identities)
    while True:
        pids = {identity[0] for identity in selected}
        children = {identity for identity, (_, fields) in inventory.items() if int(fields[1]) in pids}
        if children <= selected:
            break
        selected.update(children)
    rows = {}
    for identity in selected:
        path, fields = inventory[identity]
        try:
            io = dict(line.split(': ', 1) for line in (path / 'io').read_text().splitlines())
            rows[identity] = dict(cpu_ticks=int(fields[11]) + int(fields[12]),
                                  rss_bytes=int(fields[21]) * os.sysconf('SC_PAGE_SIZE'),
                                  read_bytes=int(io['read_bytes']), write_bytes=int(io['write_bytes']),
                                  logical_read_bytes=int(io['rchar']), logical_write_bytes=int(io['wchar']),
                                  fds=len(list((path / 'fd').iterdir())))
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', action='append', required=True, type=Path)
    parser.add_argument('--pid', '--pgid', dest='pgid', required=True, type=int,
                        help='owned root PID (including descendants in separate groups)')
    parser.add_argument('--seconds', required=True, type=float)
    parser.add_argument('--interval', type=float, default=0.5)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    if args.pgid <= 1 or args.seconds <= 0 or not 0.05 <= args.interval <= 60:
        parser.error('positive owned PGID/duration and 0.05..60 second interval required')
    if any(root.is_symlink() for root in args.root):
        parser.error('symlink roots are unsupported')
    roots = sorted(set(p.resolve(strict=True) for p in args.root))
    if any(not root.is_dir() or root.stat().st_uid != os.getuid() for root in roots):
        parser.error('roots must be owned directories')
    # Refuse overlapping roots to keep a changed hard-link category unambiguous.
    if any(a in b.parents for a in roots for b in roots if a != b):
        parser.error('roots must be disjoint')
    live = process_group(args.pgid)
    if not live:
        parser.error('owned process group is not live')
    os.umask(0o077)
    start = time.monotonic()
    processes = dict(live)
    maxima = {}
    classes = {}
    samples = 0
    max_scan = 0.0
    max_gap = 0.0
    last_begin = start
    min_free = None
    min_inodes = None
    with args.output.open('x') as output:
        while True:
            begin = time.monotonic()
            max_gap = max(max_gap, begin - last_begin)
            last_begin = begin
            disk = storage(roots)
            live = process_group(args.pgid, processes)
            processes.update(live)
            for root in roots:
                fs = os.statvfs(root)
                free = fs.f_bavail * fs.f_frsize
                min_free = free if min_free is None else min(min_free, free)
                min_inodes = fs.f_favail if min_inodes is None else min(min_inodes, fs.f_favail)
            current = dict(disk, rss_bytes=sum(row['rss_bytes'] for row in live.values()),
                           fds=sum(row['fds'] for row in live.values()), processes=len(live))
            for key, value in current.items():
                if isinstance(value, int):
                    maxima[key] = max(maxima.get(key, 0), value)
            for key, row in disk['categories'].items():
                for field, value in row.items():
                    maxima_row = classes.setdefault(key, {})
                    maxima_row[field] = max(maxima_row.get(field, 0), value)
            samples += 1
            elapsed = time.monotonic() - start
            max_scan = max(max_scan, time.monotonic() - begin)
            output.write(json.dumps(dict(kind='sample', elapsed_seconds=elapsed, **current), sort_keys=True) + '\n')
            output.flush()
            if not live or elapsed >= args.seconds:
                break
            time.sleep(max(0, args.interval - (time.monotonic() - begin)))
        counters = {key: sum(row[key] for row in processes.values())
                    for key in ('cpu_ticks', 'read_bytes', 'write_bytes', 'logical_read_bytes', 'logical_write_bytes')}
        summary = dict(schema='cec-dpos-resource-samples-v1', kind='summary',
                       elapsed_seconds=elapsed, samples=samples, sampled_peak=maxima,
                       category_sampled_peaks=classes, min_free_bytes=min_free, min_free_inodes=min_inodes,
                       process_counters_observed=counters, clock_ticks_per_second=os.sysconf('SC_CLK_TCK'),
                       maximum_scan_seconds=max_scan, maximum_sample_gap_seconds=max_gap,
                       interval_seconds=args.interval, process_group_still_live=bool(live),
                       limits='Non-atomic storage scan estimates: transients may be missed, and files observed at '
                              'different moments can overcount a simultaneous footprint. Children entirely between samples may be missed. '
                              'Category maxima are not simultaneous and must not be added. RSS includes shared pages. '
                              'Physical reads can be zero under OS cache; this is not cold-cache evidence.')
        output.write(json.dumps(summary, sort_keys=True) + '\n')
        output.flush()
        os.fsync(output.fileno())
    print(json.dumps(summary, sort_keys=True))


if __name__ == '__main__':
    main()
