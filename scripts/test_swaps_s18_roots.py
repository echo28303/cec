#!/usr/bin/env python3
"""The administrative selector cannot invent or silently retarget an instance."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('s18_named_roots',
    Path(__file__).with_name('swaps_s18_roots.py'))
roots = importlib.util.module_from_spec(spec)
spec.loader.exec_module(roots)


class SelectedRoots(unittest.TestCase):
    def test_default_and_each_explicit_named_route(self):
        self.assertEqual(roots.selected_root([], {}), roots.R2)
        for root in roots.ROOTS:
            for argv in (['--root', str(root)], ['--root=' + str(root)]):
                self.assertEqual(roots.selected_root(argv, {}), root)
                self.assertEqual(roots.selected_root(argv,
                    {'CEC_SWAPS_S18_ROOT': str(root)}), root)
            self.assertEqual(roots.selected_root([],
                {'CEC_SWAPS_S18_ROOT': str(root)}), root)

    def test_cross_instance_and_repeated_choices_refuse(self):
        with self.assertRaisesRegex(roots.RootSelectionError, 'CONFLICT'):
            roots.selected_root(['--root', str(roots.R3)],
                {'CEC_SWAPS_S18_ROOT': str(roots.R2)})
        for argv in (['--root', str(roots.R2), '--root', str(roots.R2)],
                     ['--root=' + str(roots.R2), '--root=' + str(roots.R3)]):
            with self.assertRaisesRegex(roots.RootSelectionError, 'DUPLICATE'):
                roots.selected_root(argv, {})

    def test_alias_unknown_relative_and_missing_value_refuse(self):
        for raw in ('', str(roots.R3) + '/', str(roots.R3) + '/.',
                    str(roots.R3).replace('/r3', '/r4'), 'r3'):
            with self.subTest(raw=raw):
                with self.assertRaisesRegex(roots.RootSelectionError, 'EXACT_PATH'):
                    roots.selected_root(['--root', raw], {})
                with self.assertRaisesRegex(roots.RootSelectionError, 'EXACT_PATH'):
                    roots.selected_root([], {'CEC_SWAPS_S18_ROOT': raw})
        with self.assertRaisesRegex(roots.RootSelectionError, 'VALUE'):
            roots.selected_root(['--root'], {})

    def test_helper_child_arguments_do_not_retarget_instance(self):
        with patch.object(roots.sys, 'argv',
                ['swaps_s18_isolation.py', '--exec', str(roots.R3),
                 'wallet', '--root', '/unrelated/wallet']):
            self.assertEqual(roots.selected_root(environ={
                'CEC_SWAPS_S18_ROOT': str(roots.R3)}), roots.R3)
        with patch.object(roots.sys, 'argv',
                ['swaps-s18.py', 'prepare', '--root', str(roots.R3)]):
            self.assertEqual(roots.selected_root(environ={}), roots.R3)
        self.assertEqual(roots.selected_root(
            ['--root', str(roots.R3), '--', 'wallet', '--root', '/unrelated'], {}), roots.R3)


if __name__ == '__main__':
    unittest.main()
