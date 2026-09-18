"""Public retained-child checks for namespace daemon logs and core export scope."""
import importlib.util
from pathlib import Path
import time
import unittest

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location('daemon_log_fixture', ROOT / 'crates/cec-lab/tests/ironwood_namespace_runtime.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)
S = F.S


class DaemonLogs(unittest.TestCase):
    setUp = F.RetainedRuntime.setUp
    tearDown = F.RetainedRuntime.tearDown
    write_manifest = F.RetainedRuntime.write_manifest
    install_plan = F.RetainedRuntime.install_plan

    def child(self, label, daemon_logs):
        return S.retain(label, ['/usr/bin/python3', '-I', '-B', '-c',
            'import sys;print("PUBLIC_STDOUT");print("PUBLIC_STDERR",file=sys.stderr)'], daemon_logs=daemon_logs)

    def finish(self, item):
        S.reap(item, time.monotonic() + 5)
        self.assertTrue(item['record']['reaped'])
        self.assertTrue(item['record']['identity_absent'])
        self.assertEqual(item['record']['exit_code'], 0)

    def test_daemon_output_is_in_existing_lab_export_log_tree(self):
        logs = self.run_path / 'logs'
        logs.mkdir(mode=0o700)
        item = self.child('v000-node', True)
        self.finish(item)
        for kind, expected in (('stdout', b'PUBLIC_STDOUT\n'), ('stderr', b'PUBLIC_STDERR\n')):
            source = Path(item[kind].name)
            self.assertTrue(source.resolve().is_relative_to(self.run_path / 'logs'))
            self.assertEqual(source.read_bytes(), expected)
        self.assertEqual(list(self.directory.glob('*.stdout')), [])

    def test_auxiliary_logs_remain_in_runtime_evidence(self):
        item = self.child('public-helper', False)
        self.finish(item)
        self.assertEqual(Path(item['stdout'].name).parent, self.directory)
        self.assertEqual(Path(item['stdout'].name).read_bytes(), b'PUBLIC_STDOUT\n')

    def test_symlink_log_directory_refuses_before_child_creation(self):
        (self.run_path / 'logs').symlink_to(self.directory, target_is_directory=True)
        with self.assertRaises(S.Failure):
            self.child('v001-engine', True)
        self.assertEqual(S.OWNED, [])
        self.assertEqual(list(self.directory.glob('*.stdout')), [])

    def test_only_exact_daemon_roles_can_select_export_logs(self):
        (self.run_path / 'logs').mkdir(mode=0o700)
        for label in ('v004-node', 'v000-wallet', 'client', 'public-helper'):
            with self.subTest(label=label), self.assertRaisesRegex(S.Failure, '^DAEMON_LOG_ROLE$'):
                self.child(label, True)
        self.assertEqual(S.OWNED, [])


if __name__ == '__main__':
    unittest.main()
