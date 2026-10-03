#!/usr/bin/env python3
"""Initializer-free ownership, PSS availability and metadata-only disk checks."""
import importlib.machinery
import importlib.util
import contextlib
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
loader = importlib.machinery.SourceFileLoader("nsr_resources_test", str(ROOT / "scripts/cec-nsr-resources.py"))
spec = importlib.util.spec_from_loader(loader.name, loader)
resources = importlib.util.module_from_spec(spec)
loader.exec_module(resources)


class Processes(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.proc = Path(self.temporary.name)
        boot = self.proc / "sys/kernel/random/boot_id"
        boot.parent.mkdir(parents=True)
        boot.write_text("public-synthetic-boot")
        self.namespace = self.proc / "public-namespace"
        self.namespace.write_text("")
        metadata = self.namespace.stat()
        self.netns = metadata.st_dev, metadata.st_ino
        self.process(11, 1, 100)
        self.process(12, 11, 101)
        self.process(13, 12, 102)
        self.process(90, 1, 999)
        self.roots = [dict(role="node", pid=11, start_ticks=100)]

    def process(self, pid, parent, start, *, pss=10):
        path = self.proc / str(pid)
        path.mkdir()
        fields = ["0"] * 22
        for index, value in ((0, "S"), (1, parent), (11, 20), (12, 3),
                             (17, 2), (19, start), (21, 5)):
            fields[index] = str(value)
        (path / "stat").write_text(f"{pid} (public synthetic worker) " + " ".join(fields))
        (path / "smaps_rollup").write_text(f"Pss: {pss} kB\n")
        (path / "ns").mkdir()
        os.link(self.namespace, path / "ns/net")

    def sample(self, **changes):
        arguments = dict(expected_boot_id="public-synthetic-boot", expected_netns=self.netns,
                         proc_root=self.proc, page_size=4096, clock_ticks=100)
        arguments.update(changes)
        return resources.sample_owned_processes(self.roots, **arguments)

    def test_recursive_owned_children_exclude_unrelated_process(self):
        value = self.sample()
        self.assertTrue(value["complete"])
        self.assertEqual([row["pid"] for row in value["processes"]], [11, 12, 13])
        self.assertEqual(value["aggregate_cpu_ticks"], 69)
        self.assertEqual(value["aggregate_rss_bytes"], 3 * 5 * 4096)
        self.assertEqual(value["aggregate_pss_bytes"], 3 * 10 * 1024)
        self.assertEqual(value["by_role"]["node"]["cpu_ticks"], 69)
        self.assertTrue(value["group_memory_available"])

    def test_nearest_declared_root_role_deduplicates_descendants(self):
        self.roots.append(dict(role="driver", pid=12, start_ticks=101))
        value = self.sample()
        self.assertEqual(value["process_count"], 3)
        self.assertEqual([row["role"] for row in value["processes"]], ["node", "driver", "driver"])
        self.assertEqual(value["by_role"]["driver"]["process_count"], 2)

    def test_smaller_process_quota_returns_unknown_aggregate(self):
        value = self.sample(max_processes=2)
        self.assertFalse(value["complete"])
        self.assertIn("OWNED_PROCESS_COUNT_BOUND", value["errors"])
        self.assertIsNone(value["aggregate_cpu_ticks"])
        self.assertIsNone(value["aggregate_rss_bytes"])

    def test_smaller_census_quota_fails_closed(self):
        value = self.sample(max_census_entries=1)
        self.assertFalse(value["complete"])
        self.assertIn("PROCESS_CENSUS_BOUND", value["errors"])

    def test_requested_process_ceiling_cannot_exceed_512(self):
        with self.assertRaisesRegex(resources.Refused, "PROCESS_BOUND"):
            self.sample(max_processes=513)

    def test_disappeared_root_is_unknown_not_zero(self):
        self.roots[0]["pid"] = 999
        value = self.sample()
        self.assertFalse(value["complete"])
        self.assertIsNone(value["aggregate_pss_bytes"])
        self.assertIn("PROCESS_OR_PATH_DISAPPEARED", value["errors"])

    def test_root_pid_reuse_is_refused(self):
        self.roots[0]["start_ticks"] += 1
        value = self.sample()
        self.assertIn("ROOT_GENERATION_CHANGED", value["errors"])
        self.assertEqual(value["process_count"], 0)

    def test_descendant_generation_change_after_sampling_invalidates_group(self):
        original = resources._process
        calls = 0
        def changed(proc, pid):
            nonlocal calls
            value = original(proc, pid)
            if pid == 12:
                calls += 1
                if calls == 3:
                    value["start_ticks"] += 1
            return value
        with mock.patch.object(resources, "_process", side_effect=changed):
            value = self.sample()
        self.assertEqual(value["process_count"], 3)
        self.assertFalse(value["complete"])
        self.assertIn("PROCESS_GENERATION_OR_ANCESTRY_CHANGED", value["errors"])
        self.assertIsNone(value["aggregate_cpu_ticks"])

    def test_descendant_disappearing_after_sampling_is_unknown(self):
        original = resources._process
        calls = 0
        def disappeared(proc, pid):
            nonlocal calls
            if pid == 12:
                calls += 1
                if calls == 3:
                    raise FileNotFoundError("synthetic disappearance")
            return original(proc, pid)
        with mock.patch.object(resources, "_process", side_effect=disappeared):
            value = self.sample()
        self.assertFalse(value["complete"])
        self.assertIn("PROCESS_OR_PATH_DISAPPEARED", value["errors"])
        self.assertIsNone(value["aggregate_cpu_ticks"])

    def test_absent_pss_is_unknown_not_zero(self):
        (self.proc / "12/smaps_rollup").unlink()
        value = self.sample()
        self.assertTrue(value["complete"])
        self.assertFalse(value["group_memory_available"])
        self.assertIsNone(value["aggregate_pss_bytes"])

    def test_namespace_escape_does_not_count_escaped_descendant(self):
        (self.proc / "12/ns/net").unlink()
        (self.proc / "12/ns/net").write_text("")
        value = self.sample()
        self.assertIn("DESCENDANT_NAMESPACE_CHANGED", value["errors"])
        self.assertNotIn(12, [row["pid"] for row in value["processes"]])
        self.assertIsNone(value["aggregate_pss_bytes"])

    def test_pss_permission_unknown_preserves_cpu_and_null_memory(self):
        original = resources._pss
        def denied(proc, pid):
            if pid == 12:
                raise PermissionError("synthetic permission")
            return original(proc, pid)
        with mock.patch.object(resources, "_pss", side_effect=denied):
            value = self.sample()
        self.assertTrue(value["complete"])
        self.assertFalse(value["group_memory_available"])
        self.assertIsNone(value["aggregate_pss_bytes"])
        self.assertEqual(value["aggregate_cpu_ticks"], 69)
        row = next(row for row in value["processes"] if row["pid"] == 12)
        self.assertEqual(row["pss_unavailable_reason"], "PERMISSION_UNAVAILABLE")

    def test_same_uid_census_permission_gap_is_actionable_unknown(self):
        original = resources._process
        def denied(proc, pid):
            if pid == 90:
                raise PermissionError("synthetic permission")
            return original(proc, pid)
        with mock.patch.object(resources, "_process", side_effect=denied):
            value = self.sample()
        self.assertFalse(value["complete"])
        self.assertEqual(value["inaccessible_same_uid_pids"], [90])
        self.assertIn("SAME_UID_PROCESS_CENSUS_METADATA_UNAVAILABLE", value["errors"])

    def test_other_uid_unrelated_proc_is_omitted_without_reading(self):
        original_scandir = resources.os.scandir
        original_process = resources._process
        @contextlib.contextmanager
        def different_owner(path):
            with original_scandir(path) as entries:
                proxies = []
                for entry in entries:
                    def metadata(entry=entry, **kwargs):
                        value = entry.stat(**kwargs)
                        if entry.name == "90":
                            values = list(value); values[4] = os.getuid() + 1
                            return os.stat_result(values)
                        return value
                    proxies.append(types.SimpleNamespace(name=entry.name, stat=metadata))
                yield proxies
        def never_read_other_owner(proc, pid):
            self.assertNotEqual(pid, 90)
            return original_process(proc, pid)
        with mock.patch.object(resources.os, "scandir", side_effect=different_owner), \
             mock.patch.object(resources, "_process", side_effect=never_read_other_owner):
            value = self.sample()
        self.assertTrue(value["complete"])
        self.assertEqual(value["other_uid_entries_omitted"], 1)

    def test_duplicate_declared_root_cannot_double_count(self):
        self.roots.append(dict(self.roots[0]))
        with self.assertRaisesRegex(resources.Refused, "DUPLICATE_ROOT_PID"):
            self.sample()

    def test_boot_generation_change_is_unknown(self):
        value = self.sample(expected_boot_id="changed")
        self.assertIn("BOOT_GENERATION_CHANGED", value["errors"])
        self.assertIsNone(value["aggregate_cpu_ticks"])

    def test_real_owned_child_census_excludes_separate_worker(self):
        child_code = "import time; time.sleep(1)"
        parent_code = ("import subprocess,sys; p=subprocess.Popen([sys.executable,'-c'," +
                       repr(child_code) + "]); print(p.pid,flush=True); p.wait()")
        with subprocess.Popen([sys.executable, "-c", parent_code], stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, text=True) as parent, \
             subprocess.Popen([sys.executable, "-c", child_code], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) as outsider:
            try:
                child_pid = int(parent.stdout.readline())
                root = resources._process(Path("/proc"), parent.pid)
                namespace = os.stat("/proc/self/ns/net")
                value = resources.sample_owned_processes(
                    [dict(role="driver", pid=parent.pid, start_ticks=root["start_ticks"])],
                    expected_boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                    expected_netns=(namespace.st_dev, namespace.st_ino))
                observed = {row["pid"] for row in value["processes"]}
                self.assertIn(parent.pid, observed)
                self.assertIn(child_pid, observed)
                self.assertNotIn(outsider.pid, observed)
            finally:
                parent.wait(timeout=5)
                outsider.wait(timeout=5)


class Disk(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.store = self.root / "store"
        self.wallets = self.root / "wallets"
        self.history = self.root / "history"
        for path in [self.store, self.wallets, self.history]:
            path.mkdir()
        (self.store / "database").write_bytes(b"public synthetic data")
        with (self.history / "block").open("wb") as stream:
            stream.truncate(16 * 1024 * 1024)
        os.link(self.store / "database", self.wallets / "alias")

    def sample(self, **changes):
        return resources.sample_disk(dict(store=self.store, wallet=self.wallets, history=self.history),
                                     run_root=self.root, **changes)

    def test_unique_inode_aggregate_deduplicates_cross_category_aliases(self):
        value = self.sample()
        self.assertTrue(value["complete"])
        self.assertEqual(value["aggregate"]["unique_inodes"], 5)
        self.assertEqual(value["aggregate"]["multiple_link_inodes"], 1)
        self.assertEqual(sum(area["unique_inodes"] for area in value["areas"].values()), 6)
        self.assertLess(value["aggregate"]["allocated_bytes"], value["aggregate"]["apparent_bytes"])
        self.assertGreaterEqual(value["finished_ns"], value["started_ns"])

    def test_bracketed_history_growth_is_a_size_change(self):
        before = self.sample()
        with (self.history / "block").open("r+b") as stream:
            stream.truncate(16 * 1024 * 1024 + 123)
        after = self.sample()
        self.assertLessEqual(before["finished_ns"], after["started_ns"])
        self.assertEqual(after["areas"]["history"]["apparent_bytes"] -
                         before["areas"]["history"]["apparent_bytes"], 123)
        self.assertNotIn("bandwidth", after["aggregate"])

    def test_nested_areas_deduplicate_global_inodes(self):
        value = resources.sample_disk(dict(run=self.root, history=self.history), run_root=self.root)
        self.assertEqual(value["aggregate"]["unique_inodes"], 6)
        self.assertEqual(value["areas"]["run"]["unique_inodes"], 6)

    def test_metadata_scan_never_opens_regular_file_contents(self):
        original = resources.os.open
        def directories_only(path, flags, *args, **kwargs):
            self.assertTrue(flags & os.O_DIRECTORY)
            self.assertTrue(flags & os.O_NOFOLLOW)
            return original(path, flags, *args, **kwargs)
        with mock.patch.object(resources.os, "open", side_effect=directories_only):
            self.assertTrue(self.sample()["complete"])

    def test_live_unix_socket_is_counted_by_metadata_without_opening(self):
        path = self.store / "native-signing-guard.sock"
        original_open = resources.os.open
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as guard:
            guard.bind(str(path))
            metadata = path.stat()
            def directories_only(candidate, flags, *args, **kwargs):
                self.assertTrue(flags & os.O_DIRECTORY)
                return original_open(candidate, flags, *args, **kwargs)
            with mock.patch.object(resources.os, "open", side_effect=directories_only):
                value = self.sample()
            self.assertTrue(value["complete"])
            self.assertEqual(value["aggregate"]["inode_types"],
                             dict(regular_files=2, directories=3, sockets=1))
            self.assertEqual(value["areas"]["store"]["inode_types"]["sockets"], 1)
            expected = [self.store.stat(), (self.store / "database").stat(), metadata]
            self.assertEqual(value["areas"]["store"]["allocated_bytes"],
                             sum(row.st_blocks * 512 for row in expected))
            self.assertEqual(value["areas"]["store"]["apparent_bytes"],
                             sum(row.st_size for row in expected))

    def test_fifo_is_refused_without_opening(self):
        os.mkfifo(self.store / "forbidden-fifo")
        value = self.sample()
        self.assertFalse(value["complete"])
        self.assertIn("DISK_SPECIAL_FILE_REJECTED", [row["code"] for row in value["errors"]])
        self.assertIsNone(value["aggregate"]["allocated_bytes"])

    def test_device_metadata_is_refused_without_creating_a_device(self):
        original_scandir = resources.os.scandir
        @contextlib.contextmanager
        def device_metadata(directory):
            with original_scandir(directory) as entries:
                proxies = []
                for entry in entries:
                    def metadata(entry=entry, **kwargs):
                        value = entry.stat(**kwargs)
                        if entry.name == "database":
                            values = list(value); values[0] = 0o020600
                            return os.stat_result(values)
                        return value
                    proxies.append(types.SimpleNamespace(name=entry.name, stat=metadata))
                yield proxies
        with mock.patch.object(resources.os, "scandir", side_effect=device_metadata):
            value = self.sample()
        self.assertFalse(value["complete"])
        self.assertIn("DISK_SPECIAL_FILE_REJECTED", [row["code"] for row in value["errors"]])

    def test_external_directory_escape_is_refused(self):
        with self.assertRaisesRegex(resources.Refused, "DISK_PATH_ESCAPE"):
            resources.sample_disk(dict(outside=self.root.parent), run_root=self.root)

    def test_symlink_escape_is_unknown_and_target_is_never_walked(self):
        (self.wallets / "outside").symlink_to(self.root.parent, target_is_directory=True)
        value = self.sample()
        self.assertFalse(value["complete"])
        self.assertIn("DISK_SYMLINK_REJECTED", [row["code"] for row in value["errors"]])
        self.assertIsNone(value["aggregate"]["allocated_bytes"])

    def test_symlink_area_path_cannot_escape(self):
        (self.root / "alias").symlink_to(self.root.parent, target_is_directory=True)
        value = resources.sample_disk(dict(alias=self.root / "alias"), run_root=self.root)
        self.assertFalse(value["complete"])
        self.assertIsNone(value["aggregate"]["apparent_bytes"])

    def test_smaller_scan_quota_returns_unknown_not_truncated_success(self):
        value = self.sample(max_entries=1)
        self.assertFalse(value["complete"])
        self.assertIn("DISK_SCAN_ENTRY_BOUND", [row["code"] for row in value["errors"]])
        self.assertIsNone(value["aggregate"]["apparent_bytes"])

    def test_missing_area_remains_unknown(self):
        value = resources.sample_disk(dict(missing=self.root / "missing"), run_root=self.root)
        self.assertFalse(value["complete"])
        self.assertEqual(value["errors"][0]["code"], "PROCESS_OR_PATH_DISAPPEARED")

    def test_permission_gap_is_explicit(self):
        original = resources.os.open
        def denied(path, flags, *args, **kwargs):
            if str(path) == "store":
                raise PermissionError("synthetic permission")
            return original(path, flags, *args, **kwargs)
        with mock.patch.object(resources.os, "open", side_effect=denied):
            value = self.sample()
        self.assertFalse(value["complete"])
        self.assertIn("PERMISSION_UNAVAILABLE", [row["code"] for row in value["errors"]])

    def test_directory_descriptor_quota_is_finite(self):
        with self.assertRaisesRegex(resources.Refused, "DISK_DESCRIPTOR_BOUND"):
            self.sample(max_open_directories=2)
        with self.assertRaisesRegex(resources.Refused, "DISK_DESCRIPTOR_BOUND"):
            self.sample(max_open_directories=129)

    def test_actual_descriptor_peak_includes_scandir_duplicate_at_3_4_128(self):
        original_open = resources.os.open
        original_dup = resources.os.dup
        original_scandir = resources.os.scandir
        for limit, children in ((3, 1), (4, 1), (128, 125)):
            with self.subTest(limit=limit):
                for index in range(children):
                    (self.store / f"child-{index}").mkdir(exist_ok=True)
                # Every count uses the same procfs enumeration; its temporary
                # descriptor cancels in the difference from this baseline.
                baseline = len(os.listdir("/proc/self/fd"))
                peaks = []
                def observe():
                    peaks.append(len(os.listdir("/proc/self/fd")) - baseline)
                def opened(*args, **kwargs):
                    descriptor = original_open(*args, **kwargs)
                    observe()
                    return descriptor
                def duplicated(*args, **kwargs):
                    descriptor = original_dup(*args, **kwargs)
                    observe()
                    return descriptor
                @contextlib.contextmanager
                def scanned(directory):
                    with original_scandir(directory) as entries:
                        observe()
                        yield entries
                with mock.patch.object(resources.os, "open", side_effect=opened), \
                     mock.patch.object(resources.os, "dup", side_effect=duplicated), \
                     mock.patch.object(resources.os, "scandir", side_effect=scanned):
                    value = resources.sample_disk(dict(run=self.store), run_root=self.root,
                                                  max_open_directories=limit)
                self.assertTrue(value["complete"])
                self.assertLessEqual(max(peaks), limit)
                self.assertEqual(max(peaks), 3)
                self.assertEqual(len(os.listdir("/proc/self/fd")), baseline)

    def test_1003_wallet_directories_complete_with_actual_small_fd_peaks(self):
        for index in range(1003):
            database = self.wallets / f"wallet-{index}" / "db"
            database.mkdir(parents=True)
            (database / "public-synthetic-state").touch()
        original_open = resources.os.open
        original_dup = resources.os.dup
        original_scandir = resources.os.scandir
        for limit in (4, 8):
            with self.subTest(limit=limit):
                baseline = len(os.listdir("/proc/self/fd"))
                peaks = []
                def observe():
                    peaks.append(len(os.listdir("/proc/self/fd")) - baseline)
                def opened(*args, **kwargs):
                    descriptor = original_open(*args, **kwargs)
                    observe()
                    return descriptor
                def duplicated(*args, **kwargs):
                    descriptor = original_dup(*args, **kwargs)
                    observe()
                    return descriptor
                @contextlib.contextmanager
                def scanned(directory):
                    with original_scandir(directory) as entries:
                        observe()
                        yield entries
                with mock.patch.object(resources.os, "open", side_effect=opened), \
                     mock.patch.object(resources.os, "dup", side_effect=duplicated), \
                     mock.patch.object(resources.os, "scandir", side_effect=scanned):
                    value = resources.sample_disk(dict(wallets=self.wallets), run_root=self.root,
                                                  max_open_directories=limit)
                self.assertTrue(value["complete"])
                self.assertEqual(value["aggregate"]["inode_types"],
                                 dict(regular_files=1004, directories=2007, sockets=0))
                self.assertGreaterEqual(value["metadata_directory_queue_peak"], 1003)
                self.assertLessEqual(max(peaks), limit)
                self.assertEqual(max(peaks), 3)
                self.assertEqual(len(os.listdir("/proc/self/fd")), baseline)

    def test_queued_directory_identity_is_revalidated_before_scan(self):
        child = self.store / "queued-child"
        child.mkdir()
        original = resources.os.open
        changed = False
        def replaced(path, flags, *args, **kwargs):
            nonlocal changed
            if str(path) == "queued-child" and not changed:
                changed = True
                child.rename(self.store / "retained-original")
                child.mkdir()
            return original(path, flags, *args, **kwargs)
        with mock.patch.object(resources.os, "open", side_effect=replaced):
            value = resources.sample_disk(dict(run=self.store), run_root=self.root)
        self.assertFalse(value["complete"])
        self.assertIn("DISK_DIRECTORY_GENERATION_CHANGED",
                      [row["code"] for row in value["errors"]])

    def test_queued_directory_replaced_by_external_symlink_is_never_followed(self):
        child = self.store / "queued-child"
        child.mkdir()
        original = resources.os.open
        changed = False
        def escaped(path, flags, *args, **kwargs):
            nonlocal changed
            if str(path) == "queued-child" and not changed:
                changed = True
                child.rename(self.store / "retained-original")
                child.symlink_to(self.root.parent, target_is_directory=True)
            return original(path, flags, *args, **kwargs)
        with mock.patch.object(resources.os, "open", side_effect=escaped):
            value = resources.sample_disk(dict(run=self.store), run_root=self.root)
        self.assertFalse(value["complete"])
        self.assertIsNone(value["aggregate"]["allocated_bytes"])
        self.assertEqual(value["aggregate"]["inode_types"]["directories"], 1)


if __name__ == "__main__":
    unittest.main()
