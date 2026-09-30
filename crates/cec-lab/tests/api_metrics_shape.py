"""Public get_metrics shape fixtures; no process, storage, native, or network work."""
import copy
import importlib.util
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[3]
CANARY = "PUBLIC_SYNTHETIC_API_METRICS_CANARY"


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


A = module("cec_api_metrics_shape_component", ROOT / "scripts/cec-api-matrix.py")
F = module("cec_api_metrics_storage_fixture", ROOT / "crates/cec-lab/tests/storage_metrics.py")
B = module("cec_api_metrics_diagnostic_fixture", ROOT / "crates/cec-lab/tests/bench_storage.py")


def aggregate(*, last=2, available=True):
    storage = F.storage()
    return {
        "submitted": 3, "rejected": 1, "collector_completed": 2, "collector_unresolved": 0,
        "reserve": phase(2), "publish": phase(2), "collector": phase(1), "verify": phase(3),
        "timing_scope": "monotonic within this node; bounded last1024 samples; collector completion is not wallet finality",
        "transport": {"logical_frame_bytes_sent": 100, "logical_frame_bytes_received": 90,
                      "rejected": 0, "scope": "CEC frame attempts; excludes native engine,TCP,Noise,Yamux"},
        "network_admission": admission(),
        "verification_work_pool": work_pool(),
        "storage": storage, "diagnostics": B.diagnostics(last=last, available=available),
    }


def admission():
    return {
        "schema": "cec-network-admission-v1",
        "scope": "aggregate CEC frame allocations and codec read streams since transport start; counters sampled independently; excludes kernel/Noise/Yamux buffers and caller-owned bytes",
        "queued_bytes": 0, "queued_bytes_peak": 4096, "queued_bytes_limit": 32 * 1024**2,
        "byte_budget_refused": 1, "active_read_streams": 0, "read_streams_peak": 4,
        "read_streams_limit": 64, "admitted_requests": 0, "admitted_requests_peak": 4,
        "admitted_requests_limit": 4, "per_peer_requests_peak": 2, "per_peer_requests_limit": 4,
    }


def work_pool():
    return {
        "schema": "cec-node-verification-work-pool-v1",
        "scope": ("bounded blocking proof and durable work submitted by this node; active, "
                  "active_peak, and available are sampled independently; excludes the writer "
                  "verification gate"),
        "active": 0, "active_peak": 2, "available": 2, "limit": 2,
        "admission_refused": 1,
    }


def phase(samples):
    return {"samples": samples, "p50_us": 10 if samples else None,
            "p95_us": 20 if samples else None, "p99_us": 30 if samples else None}


class ApiMetricsShape(unittest.TestCase):
    def setUp(self):
        self.matrix = object.__new__(A.Matrix)

    def reject(self, code, value):
        with self.assertRaises(A.MatrixError) as failure:
            self.matrix.metrics_shape(value)
        self.assertEqual(str(failure.exception), code)
        self.assertNotIn(CANARY, str(failure.exception))

    def test_authentic_current_available_fixture_passes(self):
        self.matrix.metrics_shape(aggregate())

    def test_authentic_lock_poisoned_variant_passes(self):
        self.matrix.metrics_shape(aggregate(available=False))

    def test_top_level_allowlist_requires_storage_and_diagnostics(self):
        for mutation in ("missing_storage", "missing_diagnostics",
                         "missing_verification_work_pool", "unknown"):
            value = aggregate()
            if mutation.startswith("missing_"):
                value.pop(mutation.removeprefix("missing_"))
            else:
                value[CANARY] = None
            self.reject("AGGREGATE_METRICS_KEYS", value)

    def test_storage_nested_allowlists_reject_unknown_fields(self):
        for path, code in [(("storage",), "AGGREGATE_STORAGE_KEYS"),
                           (("storage", "context"), "AGGREGATE_STORAGE_CONTEXT_KEYS"),
                           (("storage", "counters"), "AGGREGATE_STORAGE_COUNTER_KEYS"),
                           (("storage", "counters", "compact_file_read_bytes"),
                            "AGGREGATE_STORAGE_METRIC_KEYS"),
                           (("storage", "db_gauges"), "AGGREGATE_STORAGE_GAUGE_KEYS"),
                           (("storage", "column_families", 0), "AGGREGATE_STORAGE_CF_KEYS")]:
            value = aggregate()
            target = value
            for component in path:
                target = target[component]
            target[CANARY] = None
            self.reject(code, value)

    def test_admission_exact_public_scalar_shape_rejects_canaries_and_invalid_bounds(self):
        value = aggregate()
        value["network_admission"][CANARY] = 1
        self.reject("AGGREGATE_ADMISSION_KEYS", value)
        for field in ("schema", "scope"):
            value = aggregate()
            value["network_admission"][field] = CANARY
            self.reject("AGGREGATE_ADMISSION_SCOPE", value)
        for field, invalid in (("queued_bytes", True), ("queued_bytes_peak", 32 * 1024**2 + 1),
                               ("active_read_streams", 65), ("admitted_requests", 5),
                               ("per_peer_requests_peak", 5), ("admitted_requests_limit", 0)):
            value = aggregate()
            value["network_admission"][field] = invalid
            self.reject("AGGREGATE_ADMISSION_BOUND", value)

    def test_work_pool_exact_aggregate_shape_rejects_canaries_and_invalid_bounds(self):
        value = aggregate()
        value["verification_work_pool"][CANARY] = 1
        self.reject("AGGREGATE_WORK_POOL_KEYS", value)
        for field in ("schema", "scope"):
            value = aggregate()
            value["verification_work_pool"][field] = CANARY
            self.reject("AGGREGATE_WORK_POOL_SCOPE", value)
        for field, invalid in (("active", True), ("active", 3), ("active_peak", 3),
                               ("available", 3), ("limit", 0),
                               ("admission_refused", -1)):
            value = aggregate()
            value["verification_work_pool"][field] = invalid
            self.reject("AGGREGATE_WORK_POOL_BOUND", value)

    def test_work_pool_independent_samples_do_not_claim_active_peak_coherency(self):
        value = aggregate()
        value["verification_work_pool"].update(active=1, active_peak=0, available=2)
        self.matrix.metrics_shape(value)

    def test_storage_context_and_diagnostic_binding_are_enforced(self):
        value = aggregate()
        value["storage"]["context"]["run_id"] = "A" * 32
        self.reject("AGGREGATE_STORAGE_CONTEXT", value)
        for field in ("context", "db_open_epoch_hex"):
            value = aggregate()
            value["diagnostics"][field] = copy.deepcopy(value["diagnostics"][field])
            if field == "context":
                value["diagnostics"][field]["mode"] = "bft-control"
            else:
                value["diagnostics"][field] = "f" * 32
            self.reject("AGGREGATE_DIAGNOSTICS_CONTEXT", value)

    def test_storage_decimal_brackets_availability_and_flags_are_bounded(self):
        value = aggregate()
        value["storage"]["sample_started_ns"] = "01"
        self.reject("AGGREGATE_DECIMAL", value)
        value = aggregate()
        value["storage"]["statistics_available"] = False
        self.reject("AGGREGATE_STORAGE_STATISTICS", value)
        value = aggregate()
        value["storage"]["counters"]["compact_file_read_bytes"] = {
            "value": None, "unavailable_reason": ["STATISTICS_DISABLED"]}
        self.reject("AGGREGATE_STORAGE_UNAVAILABLE", value)
        value = aggregate()
        value["storage"]["column_families"][0]["compaction_pending"]["value"] = "2"
        self.reject("AGGREGATE_STORAGE_FLAG", value)

    def test_column_family_census_and_order_are_exact(self):
        value = aggregate()
        value["storage"]["column_families"].pop()
        self.reject("AGGREGATE_STORAGE_CF_COUNT", value)
        value = aggregate()
        value["storage"]["column_families"][0]["name"] = "meta"
        self.reject("AGGREGATE_STORAGE_CF_KEYS", value)

    def test_diagnostic_allowlists_context_and_ring_order_are_exact(self):
        value = aggregate()
        value["diagnostics"][CANARY] = None
        self.reject("AGGREGATE_DIAGNOSTICS_KEYS", value)
        value = aggregate()
        value["diagnostics"]["events"][0][CANARY] = None
        self.reject("AGGREGATE_DIAGNOSTIC_EVENT_KEYS", value)
        value = aggregate()
        value["diagnostics"]["events"][1]["sequence"] = "1"
        self.reject("AGGREGATE_DIAGNOSTIC_EVENT_ORDER", value)

    def test_unavailable_diagnostic_variant_is_still_exact(self):
        value = aggregate(available=False)
        value["diagnostics"][CANARY] = None
        self.reject("AGGREGATE_DIAGNOSTICS_KEYS", value)
        value = aggregate(available=False)
        value["diagnostics"]["unavailable_reason"] = CANARY
        self.reject("AGGREGATE_DIAGNOSTICS_UNAVAILABLE", value)


if __name__ == "__main__":
    unittest.main()
