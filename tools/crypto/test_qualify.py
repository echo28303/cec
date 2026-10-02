"""Receipt/command regressions without launching services, Cargo, or native work."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import sys
from types import SimpleNamespace

from qualify import (ROOT, child_environment, compiler_environment,
                     main, qualification_command, require_zero_swap, zero_swap_snapshot)


class QualificationTests(unittest.TestCase):
    def test_receipt_preserves_actual_nonzero_counts_and_missing_peak(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            group = root / 'unit'
            group.mkdir()
            for name, value in {'max': '0', 'current': '0', 'peak': '7',
                                'events': 'high 0\nmax 2\nfail 0\n'}.items():
                (group / ('memory.swap.' + name)).write_text(value)
            observed = zero_swap_snapshot('/unit', cgroups=root)
            self.assertEqual(observed['peak_bytes'], 7)
            self.assertEqual(observed['events']['max'], 2)
            with self.assertRaisesRegex(ValueError, 'QUALIFICATION_ZERO_SWAP_REQUIRED'):
                require_zero_swap(observed)
            (group / 'memory.swap.peak').unlink()
            (group / 'memory.swap.events').write_text('high 0\nmax 0\nfail 0\n')
            observed = zero_swap_snapshot('/unit', cgroups=root)
            self.assertIsNone(observed['peak_bytes'])
            require_zero_swap(observed)
            (group / 'memory.swap.max').write_text('max')
            with self.assertRaisesRegex(ValueError, 'SWAP_COUNTER_ENCODING'):
                zero_swap_snapshot('/unit', cgroups=root)

    def test_bad_receipt_fields_or_cgroup_escape_are_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'memory.swap.events').write_text('high 0\nmax 0\nmax 0\n')
            with self.assertRaisesRegex(ValueError, 'SWAP_EVENTS_ENCODING'):
                zero_swap_snapshot('/', cgroups=root)
            with self.assertRaisesRegex(ValueError, 'QUALIFICATION_CGROUP_PATH'):
                zero_swap_snapshot('/../escape', cgroups=root)

    def test_environment_is_explicit_and_secret_free(self):
        values = compiler_environment(['CARGO_BUILD_JOBS=24', 'RAYON_NUM_THREADS=4',
                                       'CARGO_TARGET_DIR=/tmp/cec-target',
                                       'CLANG_PATH=' + sys.executable,
                                       'CARGO_HOME=/tmp/cargo', 'RUSTUP_HOME=/tmp/rustup'])
        self.assertEqual(values['CARGO_BUILD_JOBS'], '24')
        for entries in [['AWS_SECRET_ACCESS_KEY=fixture'], ['RUSTFLAGS=--cfg bypass'],
                        ['CARGO_BUILD_JOBS=0'], ['RAYON_NUM_THREADS=4\n'],
                        ['CLANG_PATH=relative/clang'], ['CARGO_HOME=relative'],
                        ['RUSTUP_HOME=relative'], ['CLANG_PATH=/missing/clang'],
                        ['CARGO_BUILD_JOBS=8', 'CARGO_BUILD_JOBS=4']]:
            with self.assertRaises(ValueError):
                compiler_environment(entries)
        with patch.dict('os.environ', {'PRIVATE_FIXTURE_SECRET': 'not-forwarded'}):
            self.assertNotIn('PRIVATE_FIXTURE_SECRET', child_environment(values))

    def test_only_exact_public_qualification_commands_are_allowed(self):
        command = [sys.executable, '-B', 'tools/crypto/verify_public_vectors.py',
                   '--vectors', str(ROOT / '.local/public-vectors')]
        self.assertEqual(qualification_command('independent-encoding', command)[1:], command[1:])
        for invalid in [[sys.executable, '-c', 'print(1)'], command + ['--bypass'],
                        [sys.executable, '-B', 'scripts/cec-lab', '--vectors', '.local/a'],
                        [*command[:-1], '/tmp/unreviewed-vectors']]:
            with self.assertRaises(ValueError):
                qualification_command('independent-encoding', invalid)

    def test_service_configuration_has_bounded_cleanup_without_resource_caps(self):
        argv = ['qualify.py', '--stage', 'independent-encoding', '--label', 'test',
                '--timeout', '90', '--', sys.executable, '-B',
                'tools/crypto/verify_public_vectors.py', '--vectors', '.local/vectors']
        with patch.object(sys, 'argv', argv), patch.dict('os.environ', {}, clear=True), \
                patch('qualify.subprocess.run', return_value=SimpleNamespace(returncode=0)) as run:
            self.assertEqual(main(), 0)
        command = run.call_args.args[0]
        self.assertIn('--expand-environment=no', command)
        for required in ['--property=MemorySwapMax=0', '--property=RuntimeMaxSec=90',
                         '--property=TimeoutStopSec=10', '--property=KillMode=control-group']:
            self.assertIn(required, command)
        for forbidden in ['MemoryMax=', 'CPUAffinity=', 'CPUQuota=', 'TasksMax=']:
            self.assertFalse(any(forbidden in option for option in command))


if __name__ == '__main__':
    unittest.main()
