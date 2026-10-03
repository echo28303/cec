#!/usr/bin/env python3
"""Bounded, read-only NSR process and disk observations; never reads file contents.

Caller supplies exact owned process generations and their network namespace.
Raw paths remain private. These observations are samples, not physical peaks.
"""
from __future__ import annotations

import errno
import os
from pathlib import Path
import stat
import time


class Refused(RuntimeError):
    pass


def need(ok, code):
    if not ok:
        raise Refused(code)


def _error(error):
    if isinstance(error, PermissionError):
        return "PERMISSION_UNAVAILABLE"
    if isinstance(error, FileNotFoundError) or getattr(error, "errno", None) == errno.ESRCH:
        return "PROCESS_OR_PATH_DISAPPEARED"
    return "METADATA_UNAVAILABLE"


def _process(proc, pid):
    raw = (proc / str(pid) / "stat").read_text()
    fields = raw[raw.rfind(")") + 2:].split()
    need(len(fields) >= 22 and fields[0] != "Z", "PROCESS_NOT_LIVE")
    return dict(pid=pid, parent_pid=int(fields[1]), start_ticks=int(fields[19]),
                user_ticks=int(fields[11]), system_ticks=int(fields[12]),
                threads=int(fields[17]), rss_pages=max(0, int(fields[21])))


def _namespace(proc, pid):
    value = (proc / str(pid) / "ns/net").stat()
    return value.st_dev, value.st_ino


def _pss(proc, pid):
    # smaps_rollup contains numeric accounting, not mappings or private contents.
    with (proc / str(pid) / "smaps_rollup").open() as stream:
        for index, line in enumerate(stream):
            need(index < 512 and len(line) <= 4096, "SMAPS_RECORD_BOUND")
            if line.startswith("Pss:"):
                fields = line.split()
                need(len(fields) == 3 and fields[1].isdigit() and fields[2] == "kB",
                     "SMAPS_PSS_INVALID")
                return int(fields[1]) * 1024
    raise Refused("SMAPS_PSS_UNAVAILABLE")


def sample_owned_processes(roots, *, expected_boot_id, expected_netns,
                           max_processes=512, max_census_entries=65536,
                           proc_root=Path("/proc"), page_size=None, clock_ticks=None,
                           expected_uid=None):
    """Sample roots and recursively identified descendants in the same netns.

    roots: nonempty sequence of {role, pid, start_ticks}; roles are caller labels.
    A generation/ancestry change makes group aggregates unknown. PSS sharing with
    processes outside this census means its sum is not exclusive physical RAM.
    Descendants inherit their nearest declared root role; explicit roots win.
    """
    started = time.monotonic_ns()
    proc = Path(proc_root)
    need(type(max_processes) is int and 1 <= max_processes <= 512, "PROCESS_BOUND")
    need(type(max_census_entries) is int and 1 <= max_census_entries <= 65536,
         "CENSUS_BOUND")
    need(isinstance(roots, (list, tuple)) and 1 <= len(roots) <= max_processes,
         "ROOT_BOUND")
    need(isinstance(expected_netns, (list, tuple)) and len(expected_netns) == 2
         and all(type(x) is int and x >= 0 for x in expected_netns), "NETNS_IDENTITY")
    expected_netns = tuple(expected_netns)
    page_size = os.sysconf("SC_PAGE_SIZE") if page_size is None else page_size
    clock_ticks = os.sysconf("SC_CLK_TCK") if clock_ticks is None else clock_ticks
    expected_uid = os.getuid() if expected_uid is None else expected_uid
    need(type(expected_uid) is int and expected_uid >= 0, "PROCESS_OWNER")
    need(type(page_size) is int and page_size > 0 and type(clock_ticks) is int
         and clock_ticks > 0, "PROCESS_UNITS")
    declared = {}
    for root in roots:
        need(type(root) is dict and type(root.get("pid")) is int and root["pid"] > 0
             and type(root.get("start_ticks")) is int and root["start_ticks"] >= 0
             and type(root.get("role")) is str and 0 < len(root["role"]) <= 64,
             "ROOT_IDENTITY")
        need(root["pid"] not in declared, "DUPLICATE_ROOT_PID")
        declared[root["pid"]] = root
    errors, census, selected, rows = [], {}, {}, []
    scanned = None
    inaccessible_same_uid = []
    omitted_other_uid = 0
    census_complete = True
    try:
        need((proc / "sys/kernel/random/boot_id").read_text().strip() == expected_boot_id,
             "BOOT_GENERATION_CHANGED")
        for root in roots:
            need((proc / str(root["pid"])).stat().st_uid == expected_uid,
                 "ROOT_OWNER_CHANGED")
            value = _process(proc, root["pid"])
            need(value["start_ticks"] == root["start_ticks"], "ROOT_GENERATION_CHANGED")
            need(_namespace(proc, root["pid"]) == expected_netns, "ROOT_NAMESPACE_CHANGED")
            census[root["pid"]] = value
        scanned = 0
        with os.scandir(proc) as entries:
            for entry in entries:
                if not entry.name.isdigit():
                    continue
                scanned += 1
                need(scanned <= max_census_entries, "PROCESS_CENSUS_BOUND")
                pid = int(entry.name)
                if pid in declared:
                    continue
                try:
                    if entry.stat(follow_symlinks=False).st_uid != expected_uid:
                        omitted_other_uid += 1
                        continue
                    census[pid] = _process(proc, pid)
                except Refused as error:
                    if str(error) != "PROCESS_NOT_LIVE":
                        census_complete = False
                        inaccessible_same_uid.append(pid)
                except FileNotFoundError:
                    # Exited processes are outside this live census; transient
                    # children between captures remain an explicit limitation.
                    continue
                except (OSError, ValueError):
                    # Same-owner unreadable metadata can conceal descendants.
                    census_complete = False
                    inaccessible_same_uid.append(pid)
        selected = {pid: root["role"] for pid, root in declared.items()}
        changed = True
        while changed:
            changed = False
            for pid, value in census.items():
                if pid not in selected and value["parent_pid"] in selected:
                    need(len(selected) < max_processes, "OWNED_PROCESS_COUNT_BOUND")
                    selected[pid] = selected[value["parent_pid"]]
                    changed = True
        for pid, role in sorted(selected.items()):
            before = census[pid]
            need(_namespace(proc, pid) == expected_netns, "DESCENDANT_NAMESPACE_CHANGED")
            current = _process(proc, pid)
            need(current["start_ticks"] == before["start_ticks"]
                 and (pid in declared or current["parent_pid"] == before["parent_pid"]),
                 "PROCESS_GENERATION_OR_ANCESTRY_CHANGED")
            pss, pss_error = None, None
            try:
                pss = _pss(proc, pid)
            except (OSError, ValueError, Refused) as error:
                pss_error = str(error) if isinstance(error, Refused) else _error(error)
            rows.append(dict(role=role, is_root=pid in declared, **current,
                             rss_bytes=current["rss_pages"] * page_size,
                             pss_bytes=pss, pss_unavailable_reason=pss_error))
        # Check every selected generation/parent after the complete sample, so a
        # reused ancestor cannot confer ownership on newly observed descendants.
        for pid in selected:
            after = _process(proc, pid)
            before = census[pid]
            need(after["start_ticks"] == before["start_ticks"]
                 and (pid in declared or after["parent_pid"] == before["parent_pid"]),
                 "PROCESS_GENERATION_OR_ANCESTRY_CHANGED")
            need(_namespace(proc, pid) == expected_netns, "PROCESS_NAMESPACE_CHANGED")
            need((proc / str(pid)).stat().st_uid == expected_uid, "PROCESS_OWNER_CHANGED")
        need((proc / "sys/kernel/random/boot_id").read_text().strip() == expected_boot_id,
             "BOOT_GENERATION_CHANGED")
    except (OSError, ValueError, Refused) as error:
        errors.append(str(error) if isinstance(error, Refused) else _error(error))
    if not census_complete:
        errors.append("SAME_UID_PROCESS_CENSUS_METADATA_UNAVAILABLE")
    complete = not errors and len(rows) == len(selected) and bool(rows)
    pss_complete = complete and all(row["pss_bytes"] is not None for row in rows)
    by_role = {}
    for role in sorted({root["role"] for root in roots}):
        role_rows = [row for row in rows if row["role"] == role]
        role_pss_complete = complete and bool(role_rows) and all(
            row["pss_bytes"] is not None for row in role_rows)
        by_role[role] = dict(process_count=len(role_rows), complete=complete,
            cpu_ticks=sum(row["user_ticks"] + row["system_ticks"] for row in role_rows)
                if complete else None,
            rss_bytes=sum(row["rss_bytes"] for row in role_rows) if complete else None,
            pss_bytes=sum(row["pss_bytes"] for row in role_rows) if role_pss_complete else None,
            pss_available=role_pss_complete)
    return dict(schema="cec-nsr-owned-resource-sample-v1", started_ns=started,
                finished_ns=time.monotonic_ns(), complete=complete,
                group_memory_available=pss_complete, errors=errors, processes=rows,
                by_role=by_role,
                process_count=len(rows), census_entries_observed=scanned,
                census_uid=expected_uid, other_uid_entries_omitted=omitted_other_uid,
                inaccessible_same_uid_process_count=len(inaccessible_same_uid),
                inaccessible_same_uid_pids=inaccessible_same_uid[:512],
                clock_ticks_per_second=clock_ticks,
                partial_observed_cpu_ticks=sum(row["user_ticks"] + row["system_ticks"] for row in rows),
                partial_observed_rss_bytes=sum(row["rss_bytes"] for row in rows),
                aggregate_cpu_ticks=sum(row["user_ticks"] + row["system_ticks"] for row in rows)
                    if complete else None,
                aggregate_rss_bytes=sum(row["rss_bytes"] for row in rows) if complete else None,
                aggregate_pss_bytes=sum(row["pss_bytes"] for row in rows) if pss_complete else None,
                scope="instantaneous generation-checked same-UID root and descendant census; cross-UID processes excluded; own CPU only; RSS double-counts shared pages; PSS apportions pages with outside processes; neither is an exact physical peak; new/exited or reparented processes between samples may be missed")


def _open_directory(root_fd, parts, flags, expected_identity=None):
    """Reopen one root-relative directory with at most three sampler FDs."""
    current = os.dup(root_fd)
    try:
        for part in parts:
            next_fd = os.open(part, flags, dir_fd=current)
            os.close(current)
            current = next_fd
        value = os.fstat(current)
        if expected_identity is not None:
            need((value.st_dev, value.st_ino) == expected_identity,
                 "DISK_DIRECTORY_GENERATION_CHANGED")
        return current
    except BaseException:
        os.close(current)
        raise


def sample_disk(areas, *, run_root, max_entries=100000, max_open_directories=128):
    """Metadata-only descriptor-relative walks beneath one private run root.

    areas maps category labels to absolute run-contained directories. Category
    totals independently deduplicate inodes; aggregate deduplicates across areas.
    Nested/aliased categories must not be summed. Unix sockets are counted by
    inode metadata only; symlinks, FIFOs and devices fail closed. Queue only
    bounded relative paths/identities, reopening from root with NOFOLLOW checks;
    wide or deep trees never retain a descriptor for each queued directory.
    These bracketed, non-atomic samples are sizes, never bandwidth.
    """
    started = time.monotonic_ns()
    root = Path(run_root)
    need(root.is_absolute() and root.resolve(strict=True) == root and not root.is_symlink(),
         "CANONICAL_RUN_ROOT")
    need(type(max_entries) is int and 1 <= max_entries <= 100000, "DISK_ENTRY_BOUND")
    need(type(max_open_directories) is int and 3 <= max_open_directories <= 128,
         "DISK_DESCRIPTOR_BOUND")
    need(type(areas) is dict and 1 <= len(areas) <= 16, "DISK_AREA_BOUND")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    aggregate, categories, errors = {}, {}, []
    visited = 0
    queue_peak = 0
    root_fd = os.open(root, flags)
    try:
        for category, raw_path in sorted(areas.items()):
            need(type(category) is str and 0 < len(category) <= 64, "DISK_CATEGORY")
            path = Path(raw_path)
            need(path.is_absolute() and path.is_relative_to(root)
                 and all(part not in (".", "..") for part in path.relative_to(root).parts),
                 "DISK_PATH_ESCAPE")
            unique = {}
            category_errors = []
            stack = [(path.relative_to(root).parts, None)]
            queue_peak = max(queue_peak, len(stack))
            try:
                while stack:
                    parts, expected_identity = stack.pop()
                    directory = _open_directory(root_fd, parts, flags, expected_identity)
                    try:
                        metadata = os.fstat(directory)
                        key = (metadata.st_dev, metadata.st_ino)
                        if key in unique:
                            continue
                        unique[key] = metadata
                        aggregate[key] = metadata
                        with os.scandir(directory) as entries:
                            for entry in entries:
                                visited += 1
                                need(visited <= max_entries, "DISK_SCAN_ENTRY_BOUND")
                                value = entry.stat(follow_symlinks=False)
                                need(not stat.S_ISLNK(value.st_mode), "DISK_SYMLINK_REJECTED")
                                if stat.S_ISDIR(value.st_mode):
                                    need(len(stack) < max_entries, "DISK_DIRECTORY_QUEUE_BOUND")
                                    stack.append((parts + (entry.name,), (value.st_dev, value.st_ino)))
                                    queue_peak = max(queue_peak, len(stack))
                                else:
                                    need(stat.S_ISREG(value.st_mode) or stat.S_ISSOCK(value.st_mode),
                                         "DISK_SPECIAL_FILE_REJECTED")
                                    key = (value.st_dev, value.st_ino)
                                    unique[key] = value; aggregate[key] = value
                    finally:
                        os.close(directory)
            except (OSError, ValueError, Refused) as error:
                category_errors.append(str(error) if isinstance(error, Refused) else _error(error))
                errors.append(dict(category=category, code=category_errors[-1]))
            categories[category] = _disk_totals(unique, not category_errors)
    finally:
        os.close(root_fd)
    return dict(schema="cec-nsr-disk-resource-sample-v1", started_ns=started,
                finished_ns=time.monotonic_ns(), complete=not errors, errors=errors,
                visited_entries=visited, metadata_directory_queue_peak=queue_peak,
                configured_directory_fd_budget=max_open_directories,
                traversal_descriptor_ceiling=3, areas=categories,
                aggregate=_disk_totals(aggregate, not errors),
                scope="metadata-only run-contained scan; apparent bytes and allocated st_blocks*512 are distinct; unique device/inode totals include directories; category totals overlap and must not be added; inodes can also have links outside the run, so allocated totals are not exclusive incremental disk use; live writes can change sizes during the bracket; size differences are not IO or bandwidth")


def _disk_totals(objects, complete):
    apparent = sum(value.st_size for value in objects.values())
    allocated = sum(value.st_blocks * 512 for value in objects.values())
    return dict(complete=complete, unique_inodes=len(objects),
                inode_types=dict(
                    regular_files=sum(stat.S_ISREG(value.st_mode) for value in objects.values()),
                    directories=sum(stat.S_ISDIR(value.st_mode) for value in objects.values()),
                    sockets=sum(stat.S_ISSOCK(value.st_mode) for value in objects.values())),
                multiple_link_inodes=sum(value.st_nlink > 1 for value in objects.values()
                    if stat.S_ISREG(value.st_mode)),
                apparent_bytes=apparent if complete else None,
                allocated_bytes=allocated if complete else None,
                partial_observed_apparent_bytes=apparent,
                partial_observed_allocated_bytes=allocated)
