"""Focused provenance regressions; no native builds or artifact writes."""
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

from source_inputs import (FACTS_SOURCES, NATIVE_SOURCES, SOURCE_LAYOUTS,
                           check_crypto_source_census, source_sets, support_context)


class SourceInputsTests(unittest.TestCase):
    def test_common_git_root_resolves_nested_worktree_support(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            main = base / 'cec'
            common = main / '.git'
            common.mkdir(parents=True)
            (main / 'Cargo.toml').touch()
            support = base / 'cec-support'
            support.mkdir()
            candidate = main / '.local/optimization/candidate'
            candidate.mkdir(parents=True)
            with patch('source_inputs.subprocess.check_output', return_value=str(common)):
                self.assertEqual(support_context(candidate), (base, support))
            with patch('source_inputs.subprocess.check_output', return_value='.git'):
                self.assertEqual(support_context(main), (base, support))
            support.rmdir()
            with patch('source_inputs.subprocess.check_output', return_value=str(common)):
                with self.assertRaisesRegex(ValueError, 'SUPPORT_CHECKOUT_UNAVAILABLE'):
                    support_context(candidate)

    def test_missing_extra_or_symlinked_module_is_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in NATIVE_SOURCES:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
            check_crypto_source_census(root)
            extra = root / 'crates/cec-crypto/src/unbound.rs'
            extra.touch()
            with self.assertRaisesRegex(ValueError, 'CRYPTO_SOURCE_CENSUS'):
                check_crypto_source_census(root)
            extra.unlink()
            module = root / 'crates/cec-crypto/src/anchor_hint.rs'
            module.unlink()
            with self.assertRaisesRegex(ValueError, 'CRYPTO_SOURCE_CENSUS'):
                check_crypto_source_census(root)
            module.symlink_to('lib.rs')
            with self.assertRaisesRegex(ValueError, 'CRYPTO_SOURCE_CENSUS'):
                check_crypto_source_census(root)
            module.unlink()
            module.touch()
            alias = root / 'crates/cec-crypto/src/alias'
            alias.symlink_to(root, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, 'CRYPTO_SOURCE_CENSUS'):
                check_crypto_source_census(root)

    def test_only_exact_reviewed_layouts_are_supported(self):
        for layout, (runtime, tests) in SOURCE_LAYOUTS.items():
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                for name in runtime | tests:
                    path = root / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.touch()
                actual, native, facts, _inputs = source_sets(root)
                self.assertEqual(actual, layout)
                self.assertEqual(native, runtime | tests)
                self.assertEqual(facts, runtime | {'crates/cec-crypto/examples/profile_facts.rs'})

    def test_swap_runtime_and_tests_are_bound_in_all_required_sets(self):
        runtime, tests = SOURCE_LAYOUTS['candidate-paged-swaps-v1']
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in runtime | tests:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
            layout, native, facts, inputs = source_sets(root)
            self.assertEqual(layout, 'candidate-paged-swaps-v1')
            for module in ('swap.rs', 'tree_pages.rs'):
                path = 'crates/cec-crypto/src/' + module
                self.assertIn(path, native)
                self.assertIn(path, facts)
                self.assertIn(path, inputs)
            swap_tests = 'crates/cec-crypto/src/swap_tests.rs'
            self.assertIn(swap_tests, native)
            self.assertIn(swap_tests, inputs)
            self.assertNotIn(swap_tests, facts)
            for missing in ('swap.rs', 'swap_tests.rs'):
                path = root / 'crates/cec-crypto/src' / missing
                path.unlink()
                with self.assertRaisesRegex(ValueError, 'CRYPTO_SOURCE_CENSUS'):
                    source_sets(root)
                path.touch()

    def test_rust_compile_time_maps_match_qualification_census(self):
        root = Path(__file__).resolve().parents[2]
        for path, expected in [
                ('crates/cec-crypto/examples/profile_facts.rs', FACTS_SOURCES),
                ('crates/cec-crypto/src/tests.rs', NATIVE_SOURCES)]:
            source = (root / path).read_text()
            start = source.index('let crypto_source_sha256:')
            end = source.index('.into_iter()', start)
            names = re.findall(r'"(crates/cec-crypto/[^"]+)"', source[start:end])
            self.assertEqual(set(names), expected, path)
            self.assertEqual(len(names), len(expected), path)
            bindings = re.findall(
                r'"(crates/cec-crypto/[^"]+)"\s*,\s*include_bytes!\("([^"]+)"\)',
                source[start:end])
            self.assertEqual(len(bindings), len(expected), path)
            for name, included in bindings:
                self.assertEqual(((root / path).parent / included).resolve(), root / name)


if __name__ == '__main__':
    unittest.main()
