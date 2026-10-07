"""Public fixture-output contract regressions; no controller main or native state."""
import ast
import copy
import json
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest

ROOT = Path(__file__).resolve().parents[3]
CONTROLLERS = {
    'ordinary': ROOT / 'scripts/cec-llwr-submit-loss.py',
    'child': ROOT / 'scripts/cec-llwr-child-submit-loss.py',
}
FIXTURE = ROOT / 'crates/cec-lab/examples/recovery_convergence_fixture.rs'


def source_tree(mode):
    return ast.parse(CONTROLLERS[mode].read_text())


def named_function(tree, name):
    return next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name)


def fixture_command(call):
    return (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
            and isinstance(call.func.value, ast.Name) and call.func.value.id == 'C'
            and call.func.attr == 'command' and call.args and isinstance(call.args[0], ast.List)
            and call.args[0].elts and ast.unparse(call.args[0].elts[0]) == 'str(fixture_image)')


def all_fixture_outputs(tree):
    """Follow every actual plan writer in its lexical scope to a typed job.

    Only public path expressions are evaluated. Unresolved/dynamic jobs refuse
    instead of silently disappearing from the caller coverage.
    """
    execute = named_function(tree, 'execute')
    scopes = [execute] + [n for n in ast.walk(execute) if isinstance(n, ast.FunctionDef) and n is not execute]

    def lexical_nodes(node):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.FunctionDef):
                continue
            yield child
            yield from lexical_nodes(child)

    outputs = []
    for scope in scopes:
        env = dict(output=Path('/contract/run/evidence/episode'),
                   context_output=Path('/contract/run/evidence/recovery-convergence/attempt'),
                   label='scope-probe', run=SimpleNamespace(path=Path('/contract/run')))
        jobs, plans = {}, {}
        for node in lexical_nodes(scope):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                target = node.targets[0].id
                if target == 'destination':
                    try:
                        env[target] = eval(compile(ast.Expression(node.value), '<public-output-path>', 'eval'),
                                           {'__builtins__': {'str': str}}, env)
                    except Exception as error:
                        raise AssertionError('UNRESOLVED_FIXTURE_DESTINATION') from error
                value = node.value
                if isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id == 'dict':
                    fields = {k.arg: k.value for k in value.keywords}
                    if isinstance(fields.get('schema'), ast.Constant) and fields['schema'].value == 'cec-recovery-convergence-fixture-v2':
                        output = fields.get('output')
                        assert output is not None, 'MISSING_FIXTURE_OUTPUT'
                        try:
                            path = eval(compile(ast.Expression(output), '<public-job-output>', 'eval'),
                                        {'__builtins__': {'str': str}}, env)
                        except Exception as error:
                            raise AssertionError('UNRESOLVED_FIXTURE_OUTPUT') from error
                        jobs[target] = (fields['action'].value, Path(path))
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'atomic_new':
                if len(node.args) == 2 and all(isinstance(a, ast.Name) for a in node.args):
                    plans[node.args[0].id] = node.args[1].id
            if fixture_command(node):
                command = node.args[0].elts
                assert len(command) == 3 and ast.literal_eval(command[1]) == '--input', 'FIXTURE_ARGUMENT_CONTRACT'
                argument = command[2]
                assert isinstance(argument, ast.Call) and ast.unparse(argument.func) == 'str' and len(argument.args) == 1 and isinstance(argument.args[0], ast.Name), 'UNRESOLVED_FIXTURE_PLAN'
                plan = argument.args[0].id
                assert plan in plans and plans[plan] in jobs, 'UNBOUND_FIXTURE_JOB'
                action, output = jobs[plans[plan]]
                assert output.is_relative_to(env['run'].path / 'evidence/recovery-convergence'), 'OUTPUT_SCOPE'
                outputs.append((action, output))
    assert outputs, 'NO_FIXTURE_CALLERS'
    return outputs


class Refused(RuntimeError):
    pass


def need(value, code):
    if not value:
        raise Refused(code)


def private_helpers():
    tree = ast.parse((ROOT / 'scripts/cec-contention-recovery.py').read_text())
    scope = dict(Path=Path, os=os, stat=stat, need=need, MAX_JSON=4 * 1024**2,
                 encoded=lambda value: (json.dumps(value, sort_keys=True) + '\n').encode())
    functions = [named_function(tree, name) for name in ('private', 'directory', 'new')]
    exec(compile(ast.Module(body=functions, type_ignores=[]), '<maintained-private-helpers>', 'exec'), scope)
    return scope


class FixtureOutputScope(unittest.TestCase):
    def test_actual_rust_scope_applies_before_action_dispatch(self):
        rust = FIXTURE.read_text()
        root = rust.index('let dir = job.run.join("evidence/recovery-convergence");')
        guard = rust.index('need(job.output.starts_with(&dir), "OUTPUT_SCOPE")?;')
        dispatch = rust.index('match job.action.as_str()')
        self.assertLess(root, guard)
        self.assertLess(guard, dispatch)
        self.assertIn('.create_new(true)', rust)

    def test_all_ordinary_and_child_fixture_jobs_match_universal_scope(self):
        for mode in CONTROLLERS:
            with self.subTest(mode=mode):
                outputs = all_fixture_outputs(source_tree(mode))
                self.assertEqual(sorted(a for a, _ in outputs), ['context'] if mode == 'ordinary' else ['context', 'seal'])
                execute = named_function(source_tree(mode), 'execute')
                context_calls = [n for n in ast.walk(execute) if isinstance(n, ast.Call)
                                 and isinstance(n.func, ast.Name) and n.func.id == 'context']
                self.assertEqual(sorted(n.args[1].value for n in context_calls), ['after-native-context', 'before-native-context'])

    def test_old_context_or_seal_episode_destination_is_rejected(self):
        for mode in CONTROLLERS:
            for selection in (False, True):
                if selection and mode != 'child':
                    continue
                tree = source_tree(mode)
                destinations = [n for n in ast.walk(named_function(tree, 'execute')) if isinstance(n, ast.Assign)
                                and any(isinstance(t, ast.Name) and t.id == 'destination' for t in n.targets)]
                target = next(n for n in destinations if ('child-selection.json' in ast.unparse(n)) == selection)
                target.value.left = ast.Name(id='output', ctx=ast.Load())
                ast.fix_missing_locations(tree)
                with self.assertRaisesRegex(AssertionError, 'OUTPUT_SCOPE'):
                    all_fixture_outputs(tree)

    def test_future_additional_out_of_scope_fixture_job_cannot_escape_enumeration(self):
        tree = copy.deepcopy(source_tree('ordinary'))
        execute = named_function(tree, 'execute')
        extra = ast.parse('''
destination = output / 'future-selection.json'
future_job = dict(schema='cec-recovery-convergence-fixture-v2', action='seal', output=str(destination))
atomic_new(future_plan, future_job)
C.command([str(fixture_image), '--input', str(future_plan)], logs, 'future', 300, commands)
''').body
        execute.body.extend(extra)
        with self.assertRaisesRegex(AssertionError, 'OUTPUT_SCOPE'):
            all_fixture_outputs(tree)

    def test_later_valid_job_reuse_cannot_hide_an_earlier_invalid_dispatch(self):
        tree = copy.deepcopy(source_tree('ordinary'))
        execute = named_function(tree, 'execute')
        execute.body.extend(ast.parse("""
destination = output / 'bad.json'
reused_job = dict(schema='cec-recovery-convergence-fixture-v2', action='seal', output=str(destination))
atomic_new(reused_plan, reused_job)
C.command([str(fixture_image), '--input', str(reused_plan)], logs, 'first', 300, commands)
destination = context_output / 'good.json'
reused_job = dict(schema='cec-recovery-convergence-fixture-v2', action='seal', output=str(destination))
atomic_new(reused_plan, reused_job)
C.command([str(fixture_image), '--input', str(reused_plan)], logs, 'second', 300, commands)
""").body)
        with self.assertRaisesRegex(AssertionError, 'OUTPUT_SCOPE'):
            all_fixture_outputs(tree)

    def test_unbound_fixture_job_refuses_instead_of_skipping(self):
        tree = copy.deepcopy(source_tree('ordinary'))
        execute = named_function(tree, 'execute')
        execute.body.extend(ast.parse("C.command([str(fixture_image), '--input', str(unknown_plan)], logs, 'unknown', 300, commands)").body)
        with self.assertRaisesRegex(AssertionError, 'UNBOUND_FIXTURE_JOB'):
            all_fixture_outputs(tree)

    def test_directory_allocated_once_plans_remain_episode_private(self):
        for mode in CONTROLLERS:
            execute = named_function(source_tree(mode), 'execute')
            allocations = [n for n in execute.body if isinstance(n, ast.Assign)
                           and any(isinstance(t, ast.Name) and t.id == 'context_output' for t in n.targets)]
            self.assertEqual(len(allocations), 1)
            self.assertEqual(ast.unparse(allocations[0].value), "C.directory(run.path / 'evidence/recovery-convergence' / value['attempt_id'])")
            context = named_function(execute, 'context')
            plan = next(n for n in context.body if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'private_plan' for t in n.targets))
            self.assertEqual(ast.unparse(plan.value.left), 'output')
            if mode == 'child':
                selection = next(n for n in ast.walk(execute) if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'selection_plan' for t in n.targets))
                self.assertEqual(ast.unparse(selection.value.left), 'output')


class PrivateFixtureOutputs(unittest.TestCase):
    def test_private_directory_and_new_output_modes(self):
        helpers = private_helpers()
        with tempfile.TemporaryDirectory(prefix='cec-scope-') as tmp:
            parent = helpers['directory'](Path(tmp) / 'attempt')
            output = parent / 'context.json'
            helpers['new'](output, {'synthetic_public_fixture_only': True})
            self.assertEqual(stat.S_IMODE(parent.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
            self.assertEqual(parent.stat().st_uid, os.getuid())
            self.assertEqual(output.stat().st_uid, os.getuid())

    def test_directory_and_output_collisions_preserve_original(self):
        helpers = private_helpers()
        with tempfile.TemporaryDirectory(prefix='cec-scope-') as tmp:
            parent = helpers['directory'](Path(tmp) / 'attempt')
            output = parent / 'context.json'
            helpers['new'](output, b'original-public-test-bytes')
            with self.assertRaises(FileExistsError):
                helpers['directory'](parent)
            with self.assertRaises(FileExistsError):
                helpers['new'](output, b'replacement')
            self.assertEqual(output.read_bytes(), b'original-public-test-bytes')

    def test_dotdot_and_symlink_private_paths_refuse(self):
        helpers = private_helpers()
        with tempfile.TemporaryDirectory(prefix='cec-scope-') as tmp:
            root = Path(tmp)
            parent = helpers['directory'](root / 'parent')
            with self.assertRaises(Refused):
                helpers['directory'](parent / '..' / 'escaped')
            link = parent / 'attempt'
            link.symlink_to(root / 'escaped', target_is_directory=True)
            with self.assertRaises(FileExistsError):
                helpers['directory'](link)
            with self.assertRaises(Refused):
                helpers['private'](link, True)


if __name__ == '__main__':
    unittest.main(verbosity=2)
