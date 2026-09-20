#!/usr/bin/env python3
"""Public in-memory lifecycle tests for ``PositiveSession`` cleanup.

The fixtures create no processes, namespaces, network traffic, credentials, or
private runtime state.  They exercise the concrete session implementation and
its shared retained-record list directly.
"""
from __future__ import annotations

import copy
import importlib.util
from pathlib import Path
import time
import types
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[3]


def load_subject():
    path = ROOT / "crates/cec-lab/tests/ironwood_n02_positive_adapter.py"
    spec = importlib.util.spec_from_file_location("positive_session_cleanup_subject", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


A = load_subject()


def retained_items(count=10):
    items = []
    for index in range(count):
        record = {
            "operator": A.ROLES[index % len(A.ROLES)],
            "kind": "node" if index % 2 == 0 else "engine",
            "pid": 10_000 + index,
            "start_ticks": str(20_000 + index),
            "terminal": "EXIT_OBSERVED",
            "exit_code": 0,
        }
        items.append({
            "native_record": record,
            "record": {"reaped": True, "identity_absent": True, "exit_code": 0},
            "child": types.SimpleNamespace(pid=record["pid"], returncode=0),
        })
    return items


class CloseOwner:
    def __init__(self, name, events, error=None, *, closed=False):
        self.name = name
        self.events = events
        self.error = error
        self.closed = closed
        self.calls = 0

    def close(self, *args):
        self.calls += 1
        self.events.append(self.name)
        self.closed = True
        if self.error is not None:
            raise self.error


class RunView:
    def __init__(self, rows):
        self.rows = rows

    def processes(self):
        return self.rows


class FacadeOwner:
    def __init__(self, items, events, error=None, *, rows=None, closed=False):
        self.items = items
        self.events = events
        self.error = error
        self.closed = closed
        self.calls = 0
        self.run = RunView(
            [item["native_record"] for item in items] if rows is None else rows)
        self.S = types.SimpleNamespace(OWNED=list(items))

    def stop(self):
        self.calls += 1
        self.events.append("facade")
        self.closed = True
        if self.error is not None:
            raise self.error
        return {"status": "STOPPED"}


def session_fixture(*, rows=None, adapter_error=None, facade_error=None,
                    helper_error=None):
    events = []
    items = retained_items()
    adapter = CloseOwner("adapter", events, adapter_error)
    facade = FacadeOwner(items, events, facade_error, rows=rows)
    helper = CloseOwner("helper", events, helper_error)
    controller = types.SimpleNamespace(execute=lambda: {
        "status": "PASS", "mixed_traffic_native_acceptance": "NOT_RUN"})
    session = A.PositiveSession(facade, adapter, controller, helper)
    return session, items, facade, adapter, helper, events


class PositiveSessionExecuteTests(unittest.TestCase):
    def test_execute_returns_the_actual_complete_controller_result(self):
        expected = {"status": "PASS", "mixed_traffic_native_acceptance": "NOT_RUN",
                    "ordinary_payment": True}
        controller = types.SimpleNamespace(execute=lambda: expected)
        session = A.PositiveSession(object(), object(), controller, object())

        self.assertIs(session.execute(), expected)

    def test_execute_rejects_an_incomplete_acceptance_observation(self):
        controller = types.SimpleNamespace(execute=lambda: {"status": "PASS"})
        session = A.PositiveSession(object(), object(), controller, object())

        with self.assertRaisesRegex(A.Failure, "POSITIVE_EXECUTION_RESULT"):
            session.execute()


class PositiveLifecycleAdapterCloseTests(unittest.TestCase):
    def test_failed_wallet_close_keeps_adapter_open_for_outer_retry(self):
        first = RuntimeError("public wallet cleanup failed once")

        class WalletLaunch:
            def __init__(self):
                self.closed = False
                self.children = []
                self.calls = 0

            def close(self):
                self.calls += 1
                if self.calls == 1:
                    raise first
                self.closed = True

        wallet = WalletLaunch()
        adapter = object.__new__(A.PositiveLifecycleAdapter)
        adapter.helper = None
        adapter.wallet_launch = wallet
        adapter.closed = False
        deadline = time.monotonic_ns() + 1_000_000_000

        with self.assertRaises(RuntimeError) as raised:
            adapter.close(deadline)
        closed_after_failure = adapter.closed

        result = adapter.close(deadline)

        self.assertIs(raised.exception, first)
        self.assertFalse(closed_after_failure)
        self.assertEqual(wallet.calls, 2)
        self.assertTrue(adapter.closed and wallet.closed)
        self.assertEqual(result, {"schema": A.CLOSE_SCHEMA,
                                  "owned_children_remaining": 0})


class PositiveSessionCloseTests(unittest.TestCase):
    def deadline(self):
        return time.monotonic_ns() + 1_000_000_000

    def test_close_preserves_all_ten_retained_records_and_shared_list(self):
        session, outer_items, facade, adapter, helper, events = session_fixture()

        result = session.close(self.deadline())

        self.assertEqual(result, {"status": "STOPPED", "process_records": 10,
                                  "history_preserved": True})
        self.assertIs(facade.items, outer_items)
        self.assertEqual(len(facade.run.processes()), 10)
        self.assertTrue(all(row is item["native_record"]
                            for row, item in zip(facade.run.processes(), outer_items)))
        self.assertEqual(events, ["adapter", "facade", "helper"])
        self.assertTrue(adapter.closed and facade.closed and helper.closed)

    def test_close_continues_and_retains_the_first_failure(self):
        first = RuntimeError("adapter cleanup failed")
        second = RuntimeError("facade cleanup failed")
        session, _, facade, adapter, helper, events = session_fixture(
            adapter_error=first, facade_error=second)

        with self.assertRaises(RuntimeError) as raised:
            session.close(self.deadline())

        self.assertIs(raised.exception, first)
        self.assertEqual(raised.exception.cec_secondary_errors, (second,))
        self.assertEqual(events, ["adapter", "facade", "helper"])
        self.assertEqual((adapter.calls, facade.calls, helper.calls), (1, 1, 1))
        self.assertTrue(adapter.closed and facade.closed and helper.closed)

    def test_close_does_not_repeat_components_already_closed(self):
        session, _, facade, adapter, helper, events = session_fixture()

        first = session.close(self.deadline())
        second = session.close(self.deadline())

        self.assertEqual(first, second)
        self.assertEqual(events, ["adapter", "facade", "helper"])
        self.assertEqual((adapter.calls, facade.calls, helper.calls), (1, 1, 1))

    def test_close_rejects_loss_of_any_retained_record(self):
        session, items, facade, _, _, _ = session_fixture()
        facade.run.rows = [item["native_record"] for item in items[:-1]]

        with self.assertRaisesRegex(A.Failure, "POSITIVE_TERMINAL_HISTORY_CHANGED"):
            session.close(self.deadline())

    def test_close_requires_exact_retained_item_identity(self):
        session, items, facade, _, _, _ = session_fixture()
        facade.S.OWNED[3] = copy.deepcopy(items[3])

        with self.assertRaisesRegex(A.Failure, "POSITIVE_TERMINAL_CHILD_INCOMPLETE"):
            session.close(self.deadline())

    def test_close_accepts_equivalent_decoded_history_records(self):
        session, items, facade, _, _, _ = session_fixture()
        facade.run.rows = [copy.deepcopy(item["native_record"]) for item in items]

        result = session.close(self.deadline())

        # The concrete Run.processes() API decodes processes.json on each read,
        # so persisted rows cannot retain object identity.  Exact identity is
        # instead required for the in-memory S.OWNED items above.
        self.assertEqual(result["process_records"], 10)

    def test_close_rejects_every_incomplete_terminal_observation(self):
        mutations = {
            "not reaped": lambda item: item["record"].update(reaped=False),
            "identity present": lambda item: item["record"].update(identity_absent=False),
            "reap exit nonzero": lambda item: item["record"].update(exit_code=1),
            "terminal missing": lambda item: item["native_record"].update(terminal=None),
            "native exit nonzero": lambda item: item["native_record"].update(exit_code=1),
        }
        for label, mutate in mutations.items():
            with self.subTest(label=label):
                session, items, facade, _, _, _ = session_fixture()
                mutate(items[4])
                # Preserve the changed retained record as the run's exact object;
                # only the terminal observation itself is incomplete.
                facade.run.rows = [item["native_record"] for item in items]
                with self.assertRaisesRegex(
                        A.Failure, "POSITIVE_TERMINAL_CHILD_INCOMPLETE"):
                    session.close(self.deadline())


class SharedNativeItemsTests(unittest.TestCase):
    def test_facade_constructor_keeps_the_outer_coordinators_exact_list(self):
        outer_items = []
        run = types.SimpleNamespace(
            path=Path("/public/in-memory-run"),
            manifest={"run_id": "public-fixture"},
            manifest_hash="00" * 32,
            processes=lambda: [],
        )
        held = types.SimpleNamespace(path=run.path, assert_held=mock.Mock())
        holders = {name: object() for name in (*A.ROLES, "client")}
        net_fds = {name: index for index, name in enumerate(A.ROLES)}

        with mock.patch.object(A, "module_pin", side_effect=lambda module, _: module):
            facade = A.PositiveRunFacade(
                run, object(), object(), object(), held, holders, net_fds, 99,
                object(), object(), native_items=outer_items)

        self.assertIs(facade.items, outer_items)
        self.assertEqual(outer_items, [])
        held.assert_held.assert_called_once_with(run)


if __name__ == "__main__":
    unittest.main(verbosity=2)
