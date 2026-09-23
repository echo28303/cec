"""Public subprocess contracts for the existing checkout-local evidence recorder.

Copies exact recorder bytes into synthetic canonical/worktree layouts. Children
only print public text, report cwd, exit, or sleep for the timeout test.
"""
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[3]
SOURCE = ROOT / 'scripts/evidence.py'


class WorktreeEvidence(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='cec-evidence-public-')
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)

    def markers(self, parent):
        (parent / 'CEC-v0-Specification-Pack').mkdir(parents=True, exist_ok=True)
        (parent / 'cec-support').mkdir(exist_ok=True)
        (parent / 'IMPLEMENTATION_PROMPT.md').write_text('public fixture\n')

    def layout(self, name, worktree=False, marked=True):
        project = self.base / name / 'project'
        root = project / 'cec_subagents' / 'candidate' if worktree else project / 'cec'
        (root / 'scripts').mkdir(parents=True)
        script = root / 'scripts/evidence.py'
        script.write_bytes(SOURCE.read_bytes())
        if marked:
            self.markers(project)
        return project, root, script

    def invoke(self, script, code, *, label='case/command', timeout=3, extra=()):
        command = [sys.executable, '-B', '-c', code, *extra]
        argv = [sys.executable, '-B', str(script), '--label', label,
                '--timeout', str(timeout), '--', *command]
        result = subprocess.run(argv, cwd=self.base, capture_output=True,
                                text=True, timeout=12, check=False)
        return result, command

    def receipt(self, project, root, result, command, *, label='case/command'):
        path = project / 'cec-support/evidence' / (label + '.json')
        raw = path.read_bytes()
        value = json.loads(raw)
        log = path.with_suffix('.log').read_bytes()
        self.assertEqual(value, json.loads(result.stdout))
        self.assertEqual(set(value), {'command', 'cwd', 'started_utc', 'timeout_seconds',
            'resource_settings', 'pid', 'state', 'exit_code', 'timed_out',
            'duration_seconds', 'log_sha256'})
        self.assertEqual(value['state'], 'TERMINAL')
        self.assertEqual(value['cwd'], str(root))
        self.assertEqual(value['command'], command)
        self.assertEqual(value['log_sha256'], hashlib.sha256(log).hexdigest())
        self.assertGreaterEqual(value['duration_seconds'], 0)
        with self.assertRaises(ProcessLookupError):
            os.kill(value['pid'], 0)
        return value, log

    def test_canonical_success_cwd_and_literal_arguments(self):
        project, root, script = self.layout('canonical')
        literal = '$(touch never); literal argument'
        result, command = self.invoke(script,
            'import os,sys; print(os.getcwd()); print(sys.argv[1])', extra=(literal,))
        self.assertEqual(result.returncode, 0, result.stderr)
        value, log = self.receipt(project, root, result, command)
        self.assertEqual(value['exit_code'], 0)
        self.assertFalse(value['timed_out'])
        self.assertEqual(log.decode().splitlines(), [str(root), literal])
        self.assertFalse((root / 'never').exists())

    def test_worktree_success_uses_real_support_and_selected_cwd(self):
        project, root, script = self.layout('worktree', worktree=True)
        result, command = self.invoke(script, 'import os; print(os.getcwd())')
        self.assertEqual(result.returncode, 0, result.stderr)
        value, log = self.receipt(project, root, result, command)
        self.assertEqual(value['exit_code'], 0)
        self.assertFalse(value['timed_out'])
        self.assertEqual(log.decode().strip(), str(root))
        self.assertFalse((root.parent / 'cec-support').exists())

    def refused_parent(self, project, root, script):
        child_marker = root / 'CHILD-RAN'
        code = 'from pathlib import Path; Path(' + repr(str(child_marker)) + ').write_text("ran")'
        result, _ = self.invoke(script, code)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('CEC_PROJECT_PARENT', result.stderr)
        self.assertEqual(result.stdout, '')
        self.assertFalse(child_marker.exists())
        for parent in (root.parent, root.parents[1]):
            self.assertFalse((parent / 'cec-support/evidence').exists())

    def test_missing_parent_refuses_before_output_or_child(self):
        for worktree in (False, True):
            with self.subTest(worktree=worktree):
                self.refused_parent(*self.layout('missing-' + str(worktree), worktree, False))

    def test_ambiguous_parent_refuses_before_output_or_child(self):
        for worktree in (False, True):
            with self.subTest(worktree=worktree):
                project, root, script = self.layout('ambiguous-' + str(worktree), worktree)
                for parent in (root.parent, root.parents[1]):
                    self.markers(parent)
                self.refused_parent(project, root, script)

    def test_incomplete_marker_set_is_not_a_project_parent(self):
        for omitted in ('CEC-v0-Specification-Pack', 'cec-support', 'IMPLEMENTATION_PROMPT.md'):
            with self.subTest(omitted=omitted):
                project, root, script = self.layout('partial-' + omitted)
                path = project / omitted
                path.rmdir() if path.is_dir() else path.unlink()
                self.refused_parent(project, root, script)

    def test_existing_either_output_refuses_and_preserves_bytes(self):
        for suffix in ('.json', '.log'):
            with self.subTest(suffix=suffix):
                project, root, script = self.layout('existing-' + suffix)
                target = project / 'cec-support/evidence/case/command'
                target.parent.mkdir(parents=True)
                retained = Path(str(target) + suffix)
                retained.write_bytes(b'original public evidence\n')
                marker = root / 'CHILD-RAN'
                result, _ = self.invoke(script,
                    'from pathlib import Path; Path(' + repr(str(marker)) + ').touch()')
                self.assertEqual(result.returncode, 2)
                self.assertIn('evidence label exists', result.stderr)
                self.assertFalse(marker.exists())
                self.assertEqual(retained.read_bytes(), b'original public evidence\n')
                self.assertEqual(list(target.parent.iterdir()), [retained])

    def test_failure_retains_actual_exit_and_complete_log(self):
        project, root, script = self.layout('failure', worktree=True)
        result, command = self.invoke(script,
            'import sys; print("public stdout",flush=True); print("public stderr",file=sys.stderr,flush=True); sys.exit(7)')
        self.assertEqual(result.returncode, 7)
        value, log = self.receipt(project, root, result, command)
        self.assertEqual(value['exit_code'], 7)
        self.assertFalse(value['timed_out'])
        self.assertEqual(log, b'public stdout\npublic stderr\n')

    def test_timeout_retains_actual_signal_log_and_reaped_child(self):
        project, root, script = self.layout('timeout', worktree=True)
        result, command = self.invoke(script,
            'import time; print("public before timeout",flush=True); time.sleep(60)', timeout=1)
        self.assertEqual(result.returncode, 124, result.stderr)
        value, log = self.receipt(project, root, result, command)
        self.assertEqual(value['exit_code'], -signal.SIGTERM)
        self.assertTrue(value['timed_out'])
        self.assertEqual(value['timeout_seconds'], 1)
        self.assertGreaterEqual(value['duration_seconds'], 1)
        self.assertLess(value['duration_seconds'], 10)
        self.assertEqual(log, b'public before timeout\n')

    def test_label_escape_refuses_before_child(self):
        project, root, script = self.layout('escape')
        result, _ = self.invoke(script, 'print("must not execute")', label='../escaped')
        self.assertEqual(result.returncode, 2)
        self.assertIn('label must stay within evidence directory', result.stderr)
        self.assertFalse((project / 'cec-support/evidence').exists())
        self.assertFalse((project / 'cec-support/escaped.json').exists())


if __name__ == '__main__':
    unittest.main(verbosity=2)
