#!/usr/bin/env python3
"""Synthetic stopped-run export boundaries; no native or wallet execution."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location("nsr_export", ROOT / "scripts/cec-nsr-export.py")
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)
ACCOUNTING_SPEC = importlib.util.spec_from_file_location("nsr_export_actual_accounting", ROOT / "scripts/cec-nsr-accounting.py")
ACCOUNTING = importlib.util.module_from_spec(ACCOUNTING_SPEC)
ACCOUNTING_SPEC.loader.exec_module(ACCOUNTING)
RESOURCE_SPEC = importlib.util.spec_from_file_location("nsr_export_resources", ROOT / "scripts/cec-nsr-resources.py")
RESOURCES = importlib.util.module_from_spec(RESOURCE_SPEC)
RESOURCE_SPEC.loader.exec_module(RESOURCES)
FIXTURE_SPEC = importlib.util.spec_from_file_location("nsr_export_accounting_fixtures", ROOT / "crates/cec-lab/tests/nsr_accounting.py")
FIXTURES = importlib.util.module_from_spec(FIXTURE_SPEC)
FIXTURE_SPEC.loader.exec_module(FIXTURES)


def put(path, value):
    path = Path(path)
    path.write_bytes(M.encoded(value) if type(value) is dict else value)
    path.chmod(0o600)


def population():
    return {"planned": 2, "known_distinct_ids": 1, "completed_unique": 1,
        "terminal_populations": {"COMPLETED": 1, "UNKNOWN": 1}, "actions": [
            {"index": 0, "terminal": "COMPLETED", "scheduled_ns": 100, "offered_ns": 110,
             "marks": {"final_verified": 120}, "http_attempt_count": 2,
             "tx_id_hex": "private-fixture-transaction", "sender": "private-fixture-sender"},
            {"index": 1, "terminal": "UNKNOWN", "scheduled_ns": 200, "offered_ns": None,
             "marks": {}, "http_attempt_count": 0}]}


def concurrent_trace(count=3):
    return {"schema": "cec-concurrent-load-trace-v5", "clock": "single-process-Instant-origin-nanoseconds",
        "mode": "cec", "bounds": {"measured_actions": count}, "arrival_start_ns": 100,
        "arrival_window_end_ns": 200, "global_drain_deadline_ns": 300,
        "actions": [{"index": index + 1, "scheduled_ns": 100 + index, "offered_ns": 102 + index,
            "deadline_ns": 300, "finished_ns": 120 + index, "outcome": "PASS",
            "tx_id_hex": f"{index + 1:064x}", "command_in_flight": False,
            "checkpoint": {"height": 8}, "direct_http_intents": {},
            "http": {"0": {"attempt": 0, "started_ns": 104 + index, "finished_ns": 105 + index,
                "admitted": True, "code": None, "invalid_evidence": False}},
            "marks": {"pc_strictly_verified": 106 + index, "final_verified": 110 + index,
                "checkpoint_inclusion_verified": 112 + index, "target_notes_spendable": 114 + index},
            "private_alias": "private-fixture-association"} for index in range(count)]}


class Run:
    def __init__(self, path):
        self.path = path
        self.manifest = {"validators": [{"operator_id": "v000"}]}
        self.alive = False
    def processes(self):
        return [{"pid": 123}]
    def check_process(self, _):
        return self.alive


def fixture(path):
    path.chmod(0o700)
    run = Run(path)
    for name in ("wallets", "keyrings", "validators", "native-signing-guards", "wallet-configs", "evidence"):
        (path / name).mkdir(mode=0o700)
    evidence = path / "evidence/nsr"
    evidence.mkdir(mode=0o700)
    (evidence / "requests").mkdir(mode=0o700)
    (path / "evidence/replay").mkdir(mode=0o700)
    (path / "evidence/replay/v000").mkdir(mode=0o700)
    (path / "validators/v000").mkdir(mode=0o700)
    put(path / "validators/v000/metrics-token", b"disposable-fixture-token")
    put(path / "native-signing-guards/v000.json", {"fixture": "signed-history"})
    names = ["sender-fixture", "recipient-fixture"]
    put(path / "generated-public.json", {"wallet_names": names})
    for name in names:
        for kind in ("wallets", "keyrings"):
            (path / kind / name).mkdir(mode=0o700)
        put(path / "wallets" / name / "wallet.age", b"synthetic-ciphertext-not-a-wallet")
        put(path / "keyrings" / name / "head", b"synthetic-continuity-not-a-key")
        put(path / "wallet-configs" / (name + ".json"), {
            "wallet_dir": str(path / "wallets" / name), "keyring_dir": str(path / "keyrings" / name),
            "history_cache": str(path / "private-cache" / name)})
    put(evidence / "requests/0000.json", {"address": "disposable-fixture-address", "amount": 100})
    return run, evidence


def resource_fixture(path, *, missing_pss=False, generation_changed=False):
    proc = path / "synthetic-proc"
    proc.mkdir()
    boot = proc / "sys/kernel/random/boot_id"
    boot.parent.mkdir(parents=True)
    boot.write_text("private-synthetic-boot-identity")
    namespace = proc / "namespace"
    namespace.write_text("")
    metadata = namespace.stat()
    for pid, parent, role in ((11001, 1, "node"), (11002, 11001, "node"), (11003, 1, "wallet_driver")):
        process = proc / str(pid)
        process.mkdir()
        fields = ["0"] * 22
        for index, number in ((0, "S"), (1, parent), (11, 20), (12, 3), (17, 2), (19, pid), (21, 5)):
            fields[index] = str(number)
        (process / "stat").write_text(f"{pid} (private worker association) " + " ".join(fields))
        if not missing_pss or pid != 11002:
            (process / "smaps_rollup").write_text("Pss: 10 kB\n")
        (process / "ns").mkdir()
        os.link(namespace, process / "ns/net")
    roots = [dict(role="node", pid=11001, start_ticks=11001 + int(generation_changed)),
             dict(role="wallet_driver", pid=11003, start_ticks=11003)]
    return RESOURCES.sample_owned_processes(roots, expected_boot_id="private-synthetic-boot-identity",
        expected_netns=(metadata.st_dev, metadata.st_ino), proc_root=proc, page_size=4096, clock_ticks=100)


class NsrExport(unittest.TestCase):
    def test_native_mempool_observations_preserve_per_node_counts_unknown_and_legacy_absence(self):
        endpoint = dict(phase="periodic", complete=True, nodes=[dict(operator_index=index,
            generation=dict(pid=index+1,start_ticks=10,boot_id="01234567-0123-0123-0123-0123456789ab"),
            metrics={},health={},processes=[dict(kind="node",counters={}),dict(kind="engine",counters={})],
            errors=[],native_mempool=dict(state="AVAILABLE",count=count)) for index,count in enumerate((0,999,1000000))])
        public = M.endpoint_projection(endpoint)
        self.assertTrue(public["complete"])
        self.assertEqual([row["native_mempool"]["count"] for row in public["nodes"]], [0,999,1000000])
        self.assertEqual(set(public["nodes"][1]["native_mempool"]), {"state","count"})
        endpoint["nodes"][1]["native_mempool"] = dict(state="UNKNOWN",count=None)
        public = M.endpoint_projection(endpoint)
        self.assertTrue(public["reported_complete"])
        self.assertFalse(public["complete"])
        self.assertEqual(public["nodes"][1]["native_mempool"],dict(state="UNKNOWN",count=None))
        del endpoint["nodes"][1]["native_mempool"]
        public = M.endpoint_projection(endpoint)
        self.assertIsNone(public["nodes"][1]["native_mempool"])
        self.assertTrue(public["complete"])
        self.assertIsNone(M.native_mempool_projection(None))

    def test_native_mempool_invalid_bound_privacy_and_availability_payloads_refused(self):
        invalid = [dict(state="AVAILABLE",count=value) for value in (-1,1000001,True,None,"5",1.5)]
        invalid += [dict(state="UNKNOWN",count=value) for value in (0,1,False,"private-id")]
        invalid += [dict(state="AVAILABLE"),dict(count=0),dict(state="UNAVAILABLE",count=None),
            dict(state="/private/path",count=None),dict(state="AVAILABLE",count=0,private_id="secret"),
            dict(state="AVAILABLE",count=0,engine_rpc="/private/path"),dict(state=["AVAILABLE"],count=0)]
        for value in invalid:
            with self.subTest(value=value), self.assertRaisesRegex(M.Refused,"NSR_EXPORT_NATIVE_MEMPOOL"):
                M.endpoint_projection(dict(phase="periodic",complete=False,nodes=[dict(operator_index=0,native_mempool=value)]))

    def test_candidate_cache_exact_observations_absent_unknown_and_independent_atomics(self):
        cache = {key: 1 for key in M.CANDIDATE_CACHE_FIELDS}
        cache.update(scope=M.CANDIDATE_CACHE_SCOPE, retained_count=9, count_peak=1, live_caches=0)
        self.assertEqual(M.metric_projection({"abci": {"candidate_cache": cache}})["abci"]["candidate_cache"], cache)
        self.assertIsNone(M.metric_projection({"abci": {}})["abci"]["candidate_cache"])
        for modify in (lambda v: v.pop("hits"), lambda v: v.update(hits=None),
                       lambda v: v.update(hits=-1), lambda v: v.update(hits=True),
                       lambda v: v.update(hits=2**64), lambda v: v.update(wallet_id="private-id"),
                       lambda v: v.update(scope="/private/path")):
            value = copy.deepcopy(cache)
            modify(value)
            with self.assertRaises(M.Refused):
                M.candidate_cache_projection(value)

    def test_actual_owned_resource_aggregates_brackets_and_identities_withheld(self):
        with tempfile.TemporaryDirectory() as temporary:
            value = resource_fixture(Path(temporary))
            public = M.owned_resource_projection(value)
            self.assertEqual(public["aggregate_cpu_ticks"], 69)
            self.assertEqual(public["aggregate_rss_bytes"], 61440)
            self.assertEqual(public["aggregate_pss_bytes"], 30720)
            self.assertEqual(public["by_role"]["node"]["process_count"], 2)
            self.assertEqual(public["by_role"]["wallet_driver"]["cpu_ticks"], 23)
            self.assertEqual((public["started_ns"], public["finished_ns"]), (value["started_ns"], value["finished_ns"]))
            raw = M.encoded(public)
            for secret in (b"11001", b"11002", b"11003", b"private", b"census_uid", b"start_ticks", b"parent_pid", b'"processes":'):
                self.assertNotIn(secret, raw)
            endpoint = M.endpoint_projection(dict(phase="periodic", complete=False, nodes=[], owned_resources=value, disk_resources=None))
            self.assertEqual(endpoint["owned_resources"], public)
            self.assertIsNone(endpoint["disk_resources"])

    def test_actual_owned_resource_unknown_census_and_missing_pss_are_not_zero(self):
        for missing, changed in ((True, False), (False, True)):
            with self.subTest(missing_pss=missing, changed=changed), tempfile.TemporaryDirectory() as temporary:
                value = resource_fixture(Path(temporary), missing_pss=missing, generation_changed=changed)
                public = M.owned_resource_projection(value)
                self.assertIsNone(public["aggregate_pss_bytes"])
                self.assertFalse(public["group_memory_available"])
                if changed:
                    self.assertIsNone(public["aggregate_cpu_ticks"])
                    self.assertIsNone(public["aggregate_rss_bytes"])
                    self.assertEqual(public["partial_observed_cpu_ticks"], 0)
                    self.assertIn("ROOT_GENERATION_CHANGED", public["errors"])
                else:
                    self.assertTrue(public["complete"])
                    self.assertEqual(public["aggregate_cpu_ticks"], 69)
                    self.assertEqual(public["by_role"]["node"]["pss_unavailable_reason_counts"], {"PROCESS_OR_PATH_DISAPPEARED": 1})
                    self.assertEqual(public["by_role"]["wallet_driver"]["pss_bytes"], 10240)

    def test_actual_generation_change_after_sampling_retains_partial_positive_counters(self):
        original = RESOURCES._process
        calls = 0
        def changed(proc, pid):
            nonlocal calls
            value = original(proc, pid)
            if pid == 11001:
                calls += 1
                if calls == 3:
                    value["start_ticks"] += 1
            return value
        with tempfile.TemporaryDirectory() as temporary, mock.patch.object(RESOURCES, "_process", side_effect=changed):
            value = resource_fixture(Path(temporary))
        public = M.owned_resource_projection(value)
        self.assertFalse(public["complete"])
        self.assertEqual(public["partial_observed_cpu_ticks"], 69)
        self.assertEqual(public["partial_observed_rss_bytes"], 61440)
        self.assertIsNone(public["aggregate_cpu_ticks"])
        self.assertIsNone(public["aggregate_rss_bytes"])
        self.assertIsNone(public["aggregate_pss_bytes"])
        self.assertIsNone(public["by_role"]["node"]["cpu_ticks"])
        self.assertIn("PROCESS_GENERATION_OR_ANCESTRY_CHANGED", public["errors"])

    def test_owned_resource_bounds_privacy_and_census_contradictions_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            original = resource_fixture(Path(temporary))
        changes = [lambda v: v.update(private_path="/private/wallet"),
            lambda v: v.update(scope="/private/wallet"), lambda v: v.update(process_count=4),
            lambda v: v.update(aggregate_cpu_ticks=70), lambda v: v.update(partial_observed_rss_bytes=-1),
            lambda v: v.update(finished_ns=v["started_ns"]-1),
            lambda v: v.update(processes=v["processes"]*513),
            lambda v: v["processes"][0].update(wallet_id="private-id"),
            lambda v: v["processes"][0].update(pss_unavailable_reason="/private/path"),
            lambda v: v["by_role"]["node"].update(process_count=3),
            lambda v: v["by_role"].update({"/private/role": v["by_role"].pop("node")}),
            lambda v: v.update(inaccessible_same_uid_process_count=1),
            lambda v: v.update(census_entries_observed=65538), lambda v: v.update(errors=["/private/error"])]
        for index, modify in enumerate(changes):
            with self.subTest(index=index):
                value = copy.deepcopy(original)
                modify(value)
                with self.assertRaises(M.Refused):
                    M.owned_resource_projection(value)

    def test_actual_disk_inode_dedup_categories_and_partial_unknown(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            wallets = root / "wallets"
            wallets.mkdir()
            (wallets / "private-state").write_bytes(b"synthetic" * 64)
            os.link(wallets / "private-state", wallets / "private-alias")
            value = RESOURCES.sample_disk({"run": root, "wallets": wallets}, run_root=root)
            public = M.disk_resource_projection(value)
            self.assertEqual(public["aggregate"]["unique_inodes"], 3)
            self.assertEqual(public["areas"]["wallets"]["unique_inodes"], 2)
            self.assertEqual(public["aggregate"]["multiple_link_inodes"], 1)
            self.assertEqual(public["aggregate"]["inode_types"], dict(regular_files=1, directories=2, sockets=0))
            self.assertLess(public["aggregate"]["unique_inodes"], sum(row["unique_inodes"] for row in public["areas"].values()))
            for private in (str(root).encode(), b"private-state", b"private-alias"):
                self.assertNotIn(private, M.encoded(public))
            (wallets / "rejected-link").symlink_to(root / "missing")
            incomplete = M.disk_resource_projection(RESOURCES.sample_disk({"wallets": wallets}, run_root=root))
            self.assertFalse(incomplete["complete"])
            self.assertIsNone(incomplete["aggregate"]["allocated_bytes"])
            self.assertIsNotNone(incomplete["aggregate"]["partial_observed_allocated_bytes"])
            self.assertEqual(incomplete["errors"], [{"category": "wallets", "code": "DISK_SYMLINK_REJECTED"}])

    def test_actual_wide_walker_projects_metadata_queue_and_finite_descriptor_contract(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            wallets = root / "wallets"
            wallets.mkdir()
            for index in range(140):
                child = wallets / f"private-wallet-{index:03}"
                child.mkdir()
                (child / "private-state").write_bytes(b"synthetic metadata fixture")
            value = RESOURCES.sample_disk({"run": root,"wallets": wallets},run_root=root,max_open_directories=3)
            public = M.disk_resource_projection(value)
            self.assertTrue(public["complete"])
            self.assertEqual(public["metadata_directory_queue_peak"],140)
            self.assertEqual(public["configured_directory_fd_budget"],3)
            self.assertEqual(public["traversal_descriptor_ceiling"],3)
            self.assertEqual(public["aggregate"]["unique_inodes"],282)
            self.assertEqual(public["areas"]["wallets"]["unique_inodes"],281)
            self.assertEqual(public["visited_entries"],561)
            self.assertNotIn(str(root).encode(),M.encoded(public))
            self.assertNotIn(b"private-wallet",M.encoded(public))
            self.assertNotIn(b"private-state",M.encoded(public))
            for key in ("metadata_directory_queue_peak","configured_directory_fd_budget","traversal_descriptor_ceiling"):
                self.assertEqual(public[key],value[key])
            wrapped = M.resources_projection(dict(owned_resources=None,disk_resources=value))
            self.assertEqual(wrapped["disk_resources"],public)

    def test_wide_walker_added_aggregate_fields_are_required_bounded_and_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            original = RESOURCES.sample_disk({"run": root},run_root=root)
        invalid = [lambda v: v.pop("metadata_directory_queue_peak"),
            lambda v: v.pop("configured_directory_fd_budget"), lambda v: v.pop("traversal_descriptor_ceiling")]
        for key, values in (("metadata_directory_queue_peak",(None,True,-1,0,2,100001,"1")),
                            ("configured_directory_fd_budget",(None,True,2,129,"3")),
                            ("traversal_descriptor_ceiling",(None,True,0,2,4,"3"))):
            for value in values:
                invalid.append(lambda v,key=key,value=value: v.update({key:value}))
        invalid += [lambda v: v.update(private_queue_paths=["/private/wallet"]),
                    lambda v: v.update(directory_id="private-id")]
        for index, change in enumerate(invalid):
            with self.subTest(index=index):
                value=copy.deepcopy(original)
                change(value)
                with self.assertRaisesRegex(M.Refused,"NSR_EXPORT_DISK_RESOURCES"):
                    M.disk_resource_projection(value)
        unknown=copy.deepcopy(original)
        unknown.update(complete=False,errors=[dict(category="run",code="DISK_DIRECTORY_QUEUE_BOUND")])
        for totals in (unknown["aggregate"],unknown["areas"]["run"]):
            totals.update(complete=False,apparent_bytes=None,allocated_bytes=None)
        public=M.disk_resource_projection(unknown)
        self.assertFalse(public["complete"])
        self.assertIsNone(public["aggregate"]["allocated_bytes"])
        self.assertEqual(public["errors"],[dict(category="run",code="DISK_DIRECTORY_QUEUE_BOUND")])

    def test_actual_multi_area_entry_limit_preserves_each_partial_overscan(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            for index in range(10):
                (root/f"private-fixture-{index}").write_bytes(b"synthetic metadata")
            areas={category:root for category in M.DISK_CATEGORIES}
            raw=RESOURCES.sample_disk(areas,run_root=root,max_entries=3)
            public=M.disk_resource_projection(raw)
            self.assertFalse(public["complete"])
            self.assertEqual(public["visited_entries"],3+len(areas))
            self.assertEqual(len(public["errors"]),len(areas))
            self.assertEqual({error["code"] for error in public["errors"]},{"DISK_SCAN_ENTRY_BOUND"})
            self.assertIsNone(public["aggregate"]["apparent_bytes"])
            self.assertIsNone(public["aggregate"]["allocated_bytes"])
            self.assertGreater(public["aggregate"]["partial_observed_apparent_bytes"],0)
            for category,area in public["areas"].items():
                self.assertFalse(area["complete"])
                self.assertIsNone(area["allocated_bytes"])
                self.assertEqual(area["partial_observed_allocated_bytes"],raw["areas"][category]["partial_observed_allocated_bytes"])
            self.assertNotIn(b"private-fixture",M.encoded(public))
            self.assertNotIn(str(root).encode(),M.encoded(public))

    def test_default_hard_entry_limit_allows_only_matched_finite_area_overscans(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            for index in range(10):
                (root/f"public-synthetic-entry-{index}").write_bytes(b"fixture")
            for area_count in range(1,len(M.DISK_CATEGORIES)+1):
                areas={category:root for category in sorted(M.DISK_CATEGORIES)[:area_count]}
                observed=RESOURCES.sample_disk(areas,run_root=root,max_entries=3)
                # Use the actual incomplete schema and errors to exercise the
                # helper's declared 100000-entry ceiling without a heavy tree.
                boundary=copy.deepcopy(observed)
                boundary["visited_entries"]=100000+area_count
                self.assertEqual(M.disk_resource_projection(boundary)["visited_entries"],100000+area_count)
                too_many=copy.deepcopy(boundary)
                too_many["visited_entries"]+=1
                with self.assertRaisesRegex(M.Refused,"NSR_EXPORT_DISK_RESOURCES"):
                    M.disk_resource_projection(too_many)
                unmatched=copy.deepcopy(boundary)
                unmatched["errors"][0]["code"]="PERMISSION_UNAVAILABLE"
                with self.assertRaisesRegex(M.Refused,"NSR_EXPORT_DISK_RESOURCES"):
                    M.disk_resource_projection(unmatched)
                complete=copy.deepcopy(observed)
                complete.update(visited_entries=100001,complete=True,errors=[])
                with self.assertRaisesRegex(M.Refused,"NSR_EXPORT_DISK_RESOURCES"):
                    M.disk_resource_projection(complete)

    def test_disk_privacy_bounds_and_inode_denominators_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            original = RESOURCES.sample_disk({"run": root}, run_root=root)
        changes = [lambda v: v.update(path="/private/run"), lambda v: v.update(scope="/private/run"),
            lambda v: v["areas"].update({"/private/run": v["areas"].pop("run")}),
            lambda v: v.update(visited_entries=100002), lambda v: v.update(complete=False),
            lambda v: v["aggregate"].update(unique_inodes=2),
            lambda v: v["aggregate"].update(allocated_bytes=None),
            lambda v: v["aggregate"].update(apparent_bytes=-1),
            lambda v: v["aggregate"]["inode_types"].update(regular_files=99),
            lambda v: v["aggregate"].update(private_inode=123),
            lambda v: v.update(errors=[dict(category="run",code="/private/error")])]
        for index, modify in enumerate(changes):
            with self.subTest(index=index):
                value = copy.deepcopy(original)
                modify(value)
                with self.assertRaises(M.Refused):
                    M.disk_resource_projection(value)

    def test_actual_pressure_accounting_gates_original_census_and_no_f5_promotion(self):
        for mode in ("cec", "bft-control"):
            population, evidence, samples, arguments = FIXTURES.pressure_fixture(mode=mode)
            value = ACCOUNTING.pressure_accounting(population, evidence, samples, **arguments)
            result = dict(status="FAIL", stage="formal", formal_cell="F5", pressure_discovery=False,
                population="PP", mode=mode, planned=2, completed_unique=population["completed_unique"], pressure_accounting=value)
            public = M.pressure_projection(result, population, ACCOUNTING)
            self.assertEqual(public, ACCOUNTING.public_pressure_accounting(value))
            self.assertEqual(public["original_completed_unique"], 1)
            self.assertEqual(public["current"]["remaining"]["complete"], 2)
            self.assertNotIn(b"tx_id_hex", M.encoded(public))
            self.assertNotIn(b"source", M.encoded(public))
            with tempfile.TemporaryDirectory() as temporary:
                run, private = fixture(Path(temporary))
                candidate = Path(M.prepare_export(run, result, population, None, None, private, accounting=ACCOUNTING)["candidate_directory"])
                self.assertEqual({p.name for p in candidate.iterdir()}, {"result.json", "population.json", "metrics.json", "occupancy.json"})
                exported = M.read_json(candidate / "result.json")
                self.assertEqual(exported["status"], "FAIL")
                self.assertEqual(exported["pressure_accounting"], public)
                self.assertEqual(M.read_json(candidate / "population.json")["completed_unique"], 1)
            discovered = dict(result, stage="discovery", formal_cell=None, pressure_discovery=True)
            self.assertEqual(M.pressure_projection(discovered, population, ACCOUNTING), public)

    def test_v4_policy_real_classifier_export_and_stale_bindings(self):
        # Reuse the maintained synthetic trace/queue fixture and real classifier,
        # not a hand-written classification or native acceptance claim.
        spec=importlib.util.spec_from_file_location("nsr_export_campaign_classification_fixture",
            ROOT/"crates/cec-lab/tests/nsr_campaign.py")
        fixtures=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixtures)
        helper_sources={"nsr_harness":ROOT/"scripts/cec-nsr.py",
            "nsr_accounting":Path(ACCOUNTING.__file__),"nsr_export":Path(M.__file__)}
        roles={role:dict(sha256=fixtures.nsr.sha(path)) for role,path in helper_sources.items()}
        policy=fixtures.nsr.pressure_policy_binding(ROOT,dict(roles=roles))
        self.assertEqual(policy["schema"],"cec-nsr-prospective-pressure-policy-binding-v4")
        self.assertEqual(policy["declaration"]["sha256"],ACCOUNTING.PRESSURE_DECLARATION_SHA256)
        self.assertEqual(policy["declaration"]["path"],str(ROOT/"scripts/cec-nsr-pressure-policy-v4.json"))
        plan=fixtures.plans()[16]
        plan.update(count=4,arrival_interval_ms=30000,offered_interval_ms=120000,issuer_workers=4,
            preparation_workers=8,resource_profile="production")
        for style,wanted in (("pressure","PRESSURE"),("stable","STABLE_AT_TESTED_RATE")):
            material=fixtures.v3_material(plan,"a"*64,"c"*64,style)
            classification=ACCOUNTING.classify_pressure_experiment(material["pressure_accounting"],
                material["generator"],material["queue"],declaration_sha256=policy["declaration"]["sha256"])
            self.assertEqual(classification["classification"],wanted)
            result=dict(pressure_accounting=material["pressure_accounting"],
                pressure_classification=classification,pressure_policy=policy,
                pressure_generator_interval_ns=material["generator"]["bounds"]["spacing_ns"])
            public=M.pressure_classification_projection(result,material["population"],ACCOUNTING)
            self.assertEqual(public["classification"],wanted)
            self.assertIs(public["pressure_observed"],style == "pressure")
            self.assertEqual(public["helper_sha256"],{role:value["sha256"] for role,value in roles.items()})
            self.assertEqual(set(public),{"schema","classification","pressure_observed","declaration_sha256",
                "helper_sha256","trend_scope","sustained_epoch_witnesses","admission_distinct_actions",
                "admission_attempt_count","planned","trend_phase_coverage_complete","generator_complete",
                "mandatory_census_complete","fixed_drain_reconciled"})
            rendered=json.dumps(public,sort_keys=True)
            self.assertNotIn(policy["declaration"]["path"],rendered)
            self.assertNotIn("sustained_epoch_evidence",rendered)
            self.assertNotIn("admission_attempts",rendered)
            self.assertNotIn("action_index",rendered)
            for change in (lambda value:value["pressure_policy"].update(schema="cec-nsr-prospective-pressure-policy-binding-v3"),
                lambda value:value["pressure_policy"]["declaration"].update(sha256="f"*64),
                lambda value:value["pressure_policy"]["helpers"].update(nsr_export="f"*64),
                lambda value:value["pressure_policy"]["helpers"].update(nsr_accounting="f"*64)):
                stale=copy.deepcopy(result);change(stale)
                with self.assertRaisesRegex(M.Refused,"NSR_EXPORT_PRESSURE_CLASSIFICATION"):
                    M.pressure_classification_projection(stale,material["population"],ACCOUNTING)

    def test_actual_pressure_unknown_postcutoff_and_unobserved_quiet_stay_unknown(self):
        population, evidence, samples, arguments = FIXTURES.pressure_fixture()
        for stage in ("checkpoint", "spendability"):
            evidence["observations"][1][stage].update(state="UNKNOWN",reason="QUERY_FAILED")
        for node in samples[-2]["nodes"]:
            node["health"]["backlog"] = 1
            node["health"]["payment_backlog"]["pending_total"] = 1
            node["native_mempool"]["count"] = 1
        value = ACCOUNTING.pressure_accounting(population,evidence,samples,**arguments)
        result = dict(stage="formal",formal_cell="F5",population="PP",mode="cec",planned=2,
                      completed_unique=1,pressure_accounting=value)
        public = M.pressure_projection(result,population,ACCOUNTING)
        self.assertEqual(public["current"]["remaining"],dict(complete=1,remaining=0,unknown=1,not_dispatched=0))
        self.assertEqual(public["current"]["checkpoint"]["unknown"],1)
        for node in public["backlog"]["nodes"]:
            self.assertIsNone(node["first_observed_quiet_ns"])
            self.assertIsNone(node["drained_within_bound"])

    def test_pressure_gate_denominator_private_extra_and_incomplete_validator_refused(self):
        population, evidence, samples, arguments = FIXTURES.pressure_fixture()
        value = ACCOUNTING.pressure_accounting(population, evidence, samples, **arguments)
        original = dict(stage="formal", formal_cell="F5", population="PP", mode="cec", planned=2,
                        completed_unique=1, pressure_accounting=value)
        changes = [lambda r: r.update(formal_cell="F4"), lambda r: r.update(formal_cell=None),
            lambda r: r.update(population="E2E"), lambda r: r.update(mode="bft-control"),
            lambda r: r.update(planned=3), lambda r: r.update(completed_unique=2),
            lambda r: r.update(pressure_discovery="true"),
            lambda r: r["pressure_accounting"].update(status="RUNNING"),
            lambda r: r["pressure_accounting"].update(wallet_id="private-id"),
            lambda r: r["pressure_accounting"].update(actions=[]),
            lambda r: r["pressure_accounting"]["source"].update(private_path="/private/path"),
            lambda r: r["pressure_accounting"]["census"].update(private_path="/private/path"),
            lambda r: r["pressure_accounting"]["census"].update(offered=3),
            lambda r: r["pressure_accounting"]["current"]["remaining"].update(complete=3),
            lambda r: r["pressure_accounting"]["backlog"]["nodes"][0].update(queue_id="private-id"),
            lambda r: r["pressure_accounting"]["backlog"]["nodes"][0]["growth"].update(pending=99)]
        for index, modify in enumerate(changes):
            with self.subTest(index=index):
                result = copy.deepcopy(original)
                modify(result)
                with self.assertRaises(ValueError):
                    M.pressure_projection(result, population, ACCOUNTING)
        self.assertIsNone(M.pressure_projection(dict(stage="capacity", population="PP"), population, None))
        with self.assertRaises(M.Refused):
            M.pressure_projection(original, population, None)
        with self.assertRaisesRegex(M.Refused, "NSR_EXPORT_PRESSURE_VALIDATOR_REQUIRED"):
            M.pressure_projection(dict(original, status="PASS", pressure_accounting=None), population, ACCOUNTING)
        changed = copy.deepcopy(original)
        changed["pressure_accounting"]["census"].update(offered=1,offered_false=1)
        with self.assertRaisesRegex(M.Refused, "NSR_EXPORT_PRESSURE_CENSUS"):
            M.pressure_projection(changed, population, ACCOUNTING)

    def test_resources_summary_is_closed_and_missing_stays_null(self):
        self.assertIsNone(M.resources_projection(None))
        self.assertEqual(M.resources_projection(dict(owned_resources=None,disk_resources=None)), dict(owned_resources=None,disk_resources=None))
        with self.assertRaises(M.Refused):
            M.resources_projection(dict(owned_resources=None,disk_resources=None,private_path="/private/run"))
        with tempfile.TemporaryDirectory() as temporary:
            run, evidence = fixture(Path(temporary))
            owned = resource_fixture(Path(temporary))
            disk = RESOURCES.sample_disk({"run": Path(temporary)}, run_root=Path(temporary))
            wrapped = dict(owned_resources=owned,disk_resources=disk)
            result = dict(status="FAIL", resources=wrapped)
            candidate = Path(M.prepare_export(run,result,None,None,None,evidence)["candidate_directory"])
            self.assertEqual(M.read_json(candidate / "result.json")["resources"], M.resources_projection(wrapped))
            self.assertEqual({path.name for path in candidate.iterdir()}, {"result.json", "population.json", "metrics.json", "occupancy.json"})

    def test_auxiliary_generation_phases_are_retained_and_unknown_phase_refused(self):
        for phase in ("post_loss_final", "restart_baseline", "restart_final", "declared_validator_outage",
                      "collector_loss_before_stop", "collector_loss_after_rejoin"):
            projected = M.endpoint_projection({"phase": phase, "nodes": [], "complete": False})
            self.assertEqual(projected["phase"], phase)
            self.assertFalse(projected["complete"])
        with self.assertRaisesRegex(M.Refused, "NSR_EXPORT_PHASE"):
            M.endpoint_projection({"phase": "unreviewed-private-phase", "nodes": []})

    def test_actual_accounting_integration_retains_thousand_action_census_late_and_censored(self):
        actions = []
        for index in range(1, 1001):
            start = 10 + index
            row = {"index": index, "scheduled_ns": start, "offered_ns": start + 1,
                "deadline_ns": 2500, "finished_ns": start + 10, "outcome": "PASS",
                "tx_id_hex": f"{index:064x}", "command_in_flight": False,
                "checkpoint": {"height": 8}, "direct_http_intents": {},
                "http": {"0": {"attempt": 0, "started_ns": start + 2, "finished_ns": start + 3,
                    "admitted": True, "code": None, "invalid_evidence": False}},
                "marks": {"final_verified": start + 4, "checkpoint_inclusion_verified": start + 5,
                    "target_notes_spendable": start + 6}, "private_alias": "disposable-private-association"}
            if 901 <= index <= 950:
                row["marks"] = {"final_verified": 2600, "checkpoint_inclusion_verified": 2700,
                    "target_notes_spendable": 2800}
                row["finished_ns"] = 2800
            elif index > 950:
                row.update(outcome="TIMED_OUT", tx_id_hex=None, checkpoint=None, marks={})
            actions.append(row)
        trace = {"schema": "cec-concurrent-load-trace-v5", "clock": "single-process-Instant-origin-nanoseconds",
            "mode": "cec", "bounds": {"measured_actions": 1000}, "arrival_start_ns": 10,
            "arrival_window_end_ns": 2000, "global_drain_deadline_ns": 3000, "actions": actions}
        private = ACCOUNTING.action_population(trace, 1000)
        expected = ACCOUNTING.public_population(private)
        with tempfile.TemporaryDirectory() as temporary:
            run, evidence = fixture(Path(temporary))
            exported = M.prepare_export(run, {"status": "FAIL", "planned": 1000, "completed_unique": 900},
                private, None, None, evidence, accounting=ACCOUNTING)
            projected = M.read_json(Path(exported["candidate_directory"]) / "population.json")
        self.assertEqual(projected, expected)
        self.assertEqual(projected["planned"], 1000)
        self.assertEqual(projected["known_distinct_ids"], 950)
        self.assertEqual(projected["completed_unique"], 900)
        self.assertEqual(projected["late_completed_unique"], 50)
        self.assertEqual(projected["late_completion_unknown"], 50)
        self.assertEqual(projected["terminal_populations"]["LATE"], 50)
        self.assertEqual(projected["terminal_populations"]["TIMED_OUT"], 50)
        self.assertEqual(projected["right_censored"], 100)
        self.assertEqual(projected["http_attempts"], 1000)
        self.assertEqual(projected["latency"]["final_verified"]["samples"], 900)
        self.assertEqual(projected["latency"]["final_verified"]["censored"], 100)
        self.assertEqual(projected["drain_inclusive_interval_ns"], 2990)
        self.assertEqual(projected["drain_inclusive_completed_per_second"], 900 * 1e9 / 2990)
        raw = M.encoded(projected)
        self.assertNotIn(b"tx_id_hex", raw)
        self.assertNotIn(b"disposable-private-association", raw)
        self.assertNotIn(actions[0]["tx_id_hex"].encode(), raw)
        self.assertNotIn("actions", projected)

    def test_actual_accounting_null_clocks_rates_and_tail_samples_remain_null(self):
        trace = {"schema": "cec-wallet-end-to-end-trace-v2", "clock": "single-process-Instant-origin-nanoseconds",
            "mode": "cec", "actions": [{"sample": "measured", "started_ns": 10, "deadline_ns": 100,
                "finished_ns": 20, "outcome": "LOCAL_REJECTED", "tx_id_hex": None,
                "offsets_ns": {}, "commands": [], "in_flight_command": None, "depends_on": None}]}
        private = ACCOUNTING.action_population(trace, 1)
        public = M.population_projection(private, accounting=ACCOUNTING)
        for field in ("arrival_start_ns", "arrival_window_end_ns", "global_drain_deadline_ns",
                      "drain_inclusive_interval_ns", "drain_inclusive_completed_per_second",
                      "completed_within_offered_window", "completed_during_drain"):
            self.assertIsNone(public[field])
        self.assertEqual(public["terminal_populations"]["REJECTED"], 1)
        self.assertEqual(public["admitted_unknown"], 1)
        for name, quantile in public["latency"].items():
            self.assertEqual(quantile["samples"], 0)
            self.assertEqual(quantile["censored"], 0 if name in M.NSR_DEPENDENT_LATENCIES else 1)
            self.assertIsNone(quantile["median_ns"])
            self.assertIsNone(quantile["p95_ns"])
            self.assertIsNone(quantile["p99_ns"])
            self.assertEqual(quantile["missing_reason"], "NO_DEPENDENT_ACTIONS" if name in M.NSR_DEPENDENT_LATENCIES else "NO_OBSERVED_SAMPLES")
        with self.assertRaisesRegex(M.Refused, "ACCOUNTING_PIN_REQUIRED"):
            M.population_projection(private)
        leaking = types.SimpleNamespace(public_population=lambda _: {**public, "tx_id_hex": "private-fixture"})
        with self.assertRaisesRegex(M.Refused, "ACCOUNTING_SCHEMA"):
            M.population_projection(private, accounting=leaking)

    def test_actual_bft_accounting_has_native_witness_latency_and_no_cec_receipt_sample(self):
        for mode in ("bft-control", "bft"):
            trace = {"schema": "cec-concurrent-load-trace-v5", "clock": "single-process-Instant-origin-nanoseconds",
                "mode": mode, "bounds": {"measured_actions": 1}, "arrival_start_ns": 10,
                "arrival_window_end_ns": 40, "global_drain_deadline_ns": 100,
                "actions": [{"index": 1, "scheduled_ns": 10, "offered_ns": 12, "deadline_ns": 100,
                    "finished_ns": 70, "outcome": "PASS", "tx_id_hex": f"{1:064x}",
                    "command_in_flight": False, "direct_http_intents": {}, "checkpoint": {"height": 8},
                    "http": {"0": {"attempt": 0, "started_ns": 20, "finished_ns": 25,
                        "admitted": True, "code": None, "invalid_evidence": False}},
                    "marks": {"final_verified": 60, "checkpoint_inclusion_verified": 60,
                              "target_notes_spendable": 70}}]}
            private = ACCOUNTING.action_population(trace, 1)
            public = M.population_projection(private, accounting=ACCOUNTING)
            receipt = public["latency"]["receipt_to_checkpoint"]
            self.assertEqual((receipt["samples"], receipt["censored"]), (0, 0))
            self.assertEqual(receipt["missing_reason"], "BFT_CONTROL_NO_CEC_RECEIPT")
            for field in ("median_ns", "p95_ns", "p99_ns"):
                self.assertIsNone(receipt[field])
            for name in M.NSR_RECEIPT_LATENCIES:
                quantile = public["latency"][name]
                self.assertEqual(quantile["missing_reason"], "BFT_CONTROL_NO_CEC_RECEIPT")
                for field in M.NSR_LATENCY_COUNTS:
                    self.assertEqual(quantile[field], 0)
            self.assertEqual(public["latency"]["native_finality_to_witness"]["median_ns"], 10)
            self.assertEqual(public["completed_unique"], 1)
            wrong_latency = copy.deepcopy(public)
            wrong_latency["latency"]["native_finality_to_witness"] = copy.deepcopy(receipt)
            wrong = types.SimpleNamespace(public_population=lambda _: wrong_latency)
            with self.assertRaisesRegex(M.Refused, "NOT_APPLICABLE_LATENCY"):
                M.population_projection(private, accounting=wrong)

    def test_actual_serial_chain_accounting_keeps_dependent_tails_and_bound_drain(self):
        actions = []
        for index in range(2):
            start = 10 if index == 0 else 80
            end = 70 if index == 0 else 140
            actions.append({"sample": "measured", "started_ns": start, "deadline_ns": 100 if index == 0 else 180,
                "finished_ns": end, "outcome": "PASS", "tx_id_hex": f"{index+1:064x}", "checkpoint": {"height": 8 + index},
                "offsets_ns": {"admission_reported": 25 if index == 0 else 95,
                    "final_verified": 50 if index == 0 else 120,
                    "checkpoint_inclusion_verified": 60 if index == 0 else 130,
                    "target_notes_spendable": end, "dependent_input_consumption_verified": None if index == 0 else 110},
                "commands": [{"command": "send", "offsets_ns": {
                    "submit_request_started": 20 if index == 0 else 90,
                    "submit_request_complete": 25 if index == 0 else 95}}],
                "in_flight_command": None, "depends_on": None if index == 0 else 0,
                "private_alias": "disposable-private-chain-association"})
        trace = {"schema": "cec-wallet-end-to-end-trace-v2", "clock": "single-process-Instant-origin-nanoseconds",
            "mode": "cec", "actions": actions, "state": "PASS", "run_id": "c"*32,
            "run_manifest_sha256": "d"*64, "bounds": {"plan_schema": "cec-wallet-end-to-end-plan-v4",
                "plan_sha256": "a"*64, "declared_drain_seconds": 240, "drain_max_seconds": 900}}
        start, cutoff = 150, 150 + 240*10**9
        drain = {"schema": "cec-wallet-end-to-end-drain-v2", "state": "COLLECTION_COMPLETE",
            "clock": trace["clock"], "run_id": trace["run_id"], "run_manifest_sha256": trace["run_manifest_sha256"],
            "mode": "cec", "original_trace_sha256": "b"*64, "original_plan_sha256": "a"*64,
            "original_trace_state": "PASS", "measurement_finished_ns": 140,
            "started_ns": start, "cutoff_ns": cutoff, "finished_ns": cutoff+5,
            "dispatch_bound_seconds": 240, "overrun_ns": 5, "pending_at_start": 0, "unresolved_at_cutoff": 0,
            "populations": [{"sample": sample, "started_ns": start, "planned": count, "submitted": count,
                "excluded_not_submitted": 0, "invalid_original": 0, "pending_at_start": 0,
                "unresolved_at_cutoff": 0, "disposition": "DRAINED_AT_START" if count else "EMPTY_SUBMITTED_POPULATION",
                "first_observed_drained_ns": start if count else None} for sample, count in (("warmup", 0), ("measured", 2))],
            "actions": [{"index": index, "sample": "measured", "original_outcome": "PASS",
                "original_deadline_ns": row["deadline_ns"], "tx_id_hex": row["tx_id_hex"], "submitted": True,
                "disposition": "COMPLETE_BEFORE_DRAIN", "failure_code": None, "checks": [], "resolved_at_ns": None}
                for index, row in enumerate(actions)]}
        private = ACCOUNTING.action_population(trace, 2, drain=drain, trace_sha256="b"*64)
        public = M.population_projection(private, accounting=ACCOUNTING)
        self.assertEqual(public, ACCOUNTING.public_population(private))
        self.assertEqual(public["scheduling"], "SERIAL_CLOSED_LOOP")
        self.assertEqual(public["dependent_actions"], 1)
        self.assertEqual(public["latency"]["prior_witness_to_dependent_dispatch"]["median_ns"], 20)
        self.assertEqual(public["latency"]["prior_witness_to_dependent_consumption_verified"]["median_ns"], 40)
        self.assertEqual(public["latency"]["prior_witness_to_dependent_dispatch"]["samples"], 1)
        self.assertEqual(public["drain"]["population_status"], "DRAINED_AT_START")
        self.assertEqual(public["drain"]["declared_seconds"], 240)
        self.assertEqual(public["drain"]["pending_at_start"], 0)
        self.assertEqual(public["drain"]["unresolved_at_cutoff"], 0)
        self.assertEqual(public["drain"]["observation_interval_ns"], 240*10**9)
        self.assertEqual(public["drain"]["actual_elapsed_ns"], 240*10**9+5)
        self.assertIsNone(public["global_drain_deadline_ns"])
        self.assertNotIn(b"tx_id_hex", M.encoded(public))
        self.assertNotIn(b"disposable-private-chain-association", M.encoded(public))
        leaking = copy.deepcopy(public)
        leaking["drain"]["private_alias"] = "disposable-private-chain-association"
        with self.assertRaisesRegex(M.Refused, "ACCOUNTING_DRAIN"):
            M.population_projection(private, accounting=types.SimpleNamespace(public_population=lambda _: leaking))
        wrong = copy.deepcopy(public)
        wrong["latency"]["final_verified"] = {"denominator": 0, "samples": 0, "censored": 0,
            "clock_missing": 0, "observation_order": 0, "median_ns": None,
            "p95_ns": None, "p99_ns": None, "missing_reason": "NO_DEPENDENT_ACTIONS"}
        with self.assertRaisesRegex(M.Refused, "NOT_APPLICABLE_LATENCY"):
            M.population_projection(private, accounting=types.SimpleNamespace(public_population=lambda _: wrong))

    def test_actual_occupancy_retains_cec_payload_and_pinned_data_size_without_full_block_inference(self):
        row = {"height": 9, "transactions": 100, "encoded_transaction_bytes": 1000025,
            "cec_payload_bytes": 1000000, "native_data_bytes": 1000029,
            "native_block_bytes": 9999999, "full_block_bytes": 9999999, "private_alias": "private-occupancy"}
        public = M.occupancy_projection(row)
        self.assertEqual(public["cec_payload_bytes"], 1000000)
        self.assertEqual(public["native_data_bytes"], 1000029)
        self.assertIsNone(public["native_block_bytes"])
        self.assertEqual(public["native_block_bytes_unavailable_reason"], "NATIVE_PROTOBUF_BLOCK_SIZE_NOT_MEASURED")
        self.assertNotIn("full_block_bytes", public)
        self.assertNotIn(b"private-occupancy", M.encoded(public))
        old = M.occupancy_projection({"height": 8, "transactions": 0, "encoded_transaction_bytes": 0})
        self.assertIsNone(old["cec_payload_bytes"])
        self.assertIsNone(old["native_data_bytes"])
        self.assertIsNone(old["native_block_bytes"])
        for field in ("cec_payload_bytes", "native_data_bytes"):
            for bad in (-1, True, M.NUMBER_LIMIT):
                with self.subTest(field=field, bad=bad), self.assertRaises(M.Refused):
                    M.occupancy_projection({**row, field: bad})
        with tempfile.TemporaryDirectory() as temporary:
            run, evidence = fixture(Path(temporary))
            exported = M.prepare_export(run, {"status": "PASS"}, None, None, [row], evidence)
            candidate = M.read_json(Path(exported["candidate_directory"]) / "occupancy.json")
            self.assertEqual(candidate["blocks"], [public])

    def test_lateness_and_first_authenticated_receipt_are_closed_scalar_aggregates(self):
        trace = concurrent_trace()
        private = ACCOUNTING.action_population(trace, 3)
        public = M.population_projection(private, accounting=ACCOUNTING)
        for name, duration in (("schedule_to_offer", 2), ("schedule_to_first_http_dispatch", 4)):
            row = public["lateness"][name]
            self.assertEqual((row["denominator"], row["samples"], row["missing"],
                              row["observation_order"], row["not_applicable"]), (3, 3, 0, 0, 0))
            for field in M.NSR_LATENESS_QUANTILES:
                self.assertEqual(row[field], duration)
        latency = public["latency"]
        self.assertEqual(latency["recipient_final_to_checkpoint"], latency["receipt_to_checkpoint"])
        self.assertEqual(latency["recipient_final_to_checkpoint"]["median_ns"], 2)
        self.assertEqual(latency["dispatch_to_first_authenticated_receipt"]["median_ns"], 2)
        self.assertEqual(latency["first_authenticated_receipt_to_checkpoint"]["median_ns"], 6)
        self.assertEqual(latency["dispatch_to_first_authenticated_receipt"]["denominator"], 3)
        with tempfile.TemporaryDirectory() as temporary:
            run, evidence = fixture(Path(temporary))
            exported = M.prepare_export(run, {"status": "PASS"}, private, None, None,
                                        evidence, accounting=ACCOUNTING)
            candidate = Path(exported["candidate_directory"])
            self.assertEqual({path.name for path in candidate.iterdir()},
                             {"result.json", "population.json", "metrics.json", "occupancy.json"})
            self.assertEqual(M.read_json(candidate / "population.json"), public)
        raw = M.encoded(public)
        for withheld in ("private-fixture-association", "tx_id_hex", "scheduled_ns", "offered_ns", "dispatch_ns"):
            self.assertNotIn(withheld.encode(), raw)
        for row in trace["actions"]:
            self.assertNotIn(row["tx_id_hex"].encode(), raw)

    def test_missing_lateness_and_authenticated_receipt_order_preserve_census_and_nulls(self):
        trace = concurrent_trace()
        trace["actions"][0]["marks"]["pc_strictly_verified"] = None
        trace["actions"][1]["marks"]["pc_strictly_verified"] = 119
        trace["actions"][2].update(offered_ns=None, http={}, outcome="TIMED_OUT",
                                   tx_id_hex=None, checkpoint=None, marks={})
        private = ACCOUNTING.action_population(trace, 3)
        public = M.population_projection(private, accounting=ACCOUNTING)
        self.assertEqual(public["completed_unique"], 2)
        for row in public["lateness"].values():
            self.assertEqual((row["denominator"], row["samples"], row["missing"]), (3, 2, 1))
        receipt = public["latency"]["first_authenticated_receipt_to_checkpoint"]
        self.assertEqual((receipt["denominator"], receipt["samples"], receipt["censored"],
                          receipt["clock_missing"], receipt["observation_order"]), (3, 0, 3, 1, 1))
        self.assertEqual(receipt["missing_reason"], "NO_OBSERVED_SAMPLES")
        for field in ("median_ns", "p95_ns", "p99_ns"):
            self.assertIsNone(receipt[field])
        dispatch = public["latency"]["dispatch_to_first_authenticated_receipt"]
        self.assertEqual((dispatch["samples"], dispatch["censored"], dispatch["clock_missing"]), (1, 2, 1))
        self.assertEqual(dispatch["median_ns"], 14)

    def test_absent_lateness_observations_remain_null_and_serial_schedule_is_not_applicable(self):
        trace = concurrent_trace(1)
        trace["actions"][0].update(offered_ns=None, http={}, outcome="TIMED_OUT",
                                   tx_id_hex=None, checkpoint=None, marks={})
        public = M.population_projection(ACCOUNTING.action_population(trace, 1), accounting=ACCOUNTING)
        for row in public["lateness"].values():
            self.assertEqual((row["denominator"], row["samples"], row["missing"]), (1, 0, 1))
            self.assertEqual(row["missing_reason"], "NO_OBSERVED_SAMPLES")
            for field in M.NSR_LATENESS_QUANTILES:
                self.assertIsNone(row[field])
        trace = {"schema": "cec-wallet-end-to-end-trace-v2", "clock": "single-process-Instant-origin-nanoseconds",
            "mode": "cec", "actions": [{"sample": "measured", "started_ns": 10, "deadline_ns": 100,
                "finished_ns": 20, "outcome": "LOCAL_REJECTED", "tx_id_hex": None,
                "offsets_ns": {}, "commands": [], "in_flight_command": None, "depends_on": None}]}
        serial = M.population_projection(ACCOUNTING.action_population(trace, 1), accounting=ACCOUNTING)
        for row in serial["lateness"].values():
            self.assertEqual((row["denominator"], row["samples"], row["missing"], row["not_applicable"]), (1, 0, 0, 1))
            self.assertEqual(row["missing_reason"], "SERIAL_NO_INDEPENDENT_SCHEDULE")

    def test_projection_refuses_private_extra_missing_negative_and_inconsistent_aggregate_fields(self):
        private = ACCOUNTING.action_population(concurrent_trace(), 3)
        public = ACCOUNTING.public_population(private)
        def projected(value):
            return M.population_projection(private, accounting=types.SimpleNamespace(public_population=lambda _: value))
        cases = []
        for group, name in (("lateness", "schedule_to_offer"),
                            ("latency", "dispatch_to_first_authenticated_receipt")):
            for field, value in (("samples", -1), ("samples", True), ("median_ns", -1),
                                 ("median_ns", 2**64), ("median_ns", f"{1:064x}"),
                                 ("missing_reason", "/private/wallet"), ("private_alias", "private-fixture-association")):
                changed = copy.deepcopy(public)
                changed[group][name][field] = value
                cases.append(changed)
            for field in ("denominator", "samples", "observation_order"):
                changed = copy.deepcopy(public)
                del changed[group][name][field]
                cases.append(changed)
            changed = copy.deepcopy(public)
            changed[group][name]["denominator"] += 1
            cases.append(changed)
            changed = copy.deepcopy(public)
            changed[group][name]["p95_ns"] = 1
            cases.append(changed)
        changed = copy.deepcopy(public)
        changed["lateness"]["scheduled_ns"] = 100
        cases.append(changed)
        changed = copy.deepcopy(public)
        changed["lateness"]["schedule_to_offer"]["not_applicable"] = 1
        cases.append(changed)
        changed = copy.deepcopy(public)
        changed["latency"]["recipient_final_to_checkpoint"]["median_ns"] = 1
        cases.append(changed)
        changed = copy.deepcopy(public)
        changed["latency"]["dispatch_to_first_authenticated_receipt"] = {
            **{field: 0 for field in M.NSR_LATENCY_COUNTS},
            "median_ns": None, "p95_ns": None, "p99_ns": None,
            "missing_reason": "BFT_CONTROL_NO_CEC_RECEIPT"}
        cases.append(changed)
        for index, value in enumerate(cases):
            with self.subTest(index=index), self.assertRaises(M.Refused):
                projected(value)
        # A categorized reversed observation is retained as an unknown duration.
        changed = copy.deepcopy(public)
        row = changed["lateness"]["schedule_to_offer"]
        row.update(samples=0, observation_order=3, missing_reason="NO_OBSERVED_SAMPLES")
        row.update({field: None for field in M.NSR_LATENESS_QUANTILES})
        self.assertEqual(projected(changed)["lateness"]["schedule_to_offer"], row)

    def test_projection_drops_aliases_transactions_raw_diagnostics_and_paths(self):
        projected = M.population_projection(population())
        raw = M.encoded(projected)
        self.assertNotIn(b"private-fixture", raw)
        self.assertEqual(projected["actions"][1]["offered_ns"], None)
        self.assertEqual(projected["actions"][1]["http_attempt_count"], 0)
        metrics = M.metric_projection({"submitted": 1000, "private_fixture": "private-path",
            "diagnostics": {"events": [{"tx_id_hex": "private-fixture"}]},
            "verification": {"hits": 100, "private_field": 1000},
            "transport": {"logical_frame_bytes_sent": 12}})
        self.assertEqual(metrics["submitted"], 1000)
        self.assertIsNone(metrics["rejected"])
        self.assertEqual(metrics["transport"]["logical_frame_bytes_sent"], 12)
        self.assertNotIn(b"private", M.encoded(metrics))

    def test_partition_failure_and_boolean_counter_are_refused(self):
        for field, value in (("planned", True), ("completed_unique", 2), ("known_distinct_ids", None)):
            changed = population()
            changed[field] = value
            with self.subTest(field=field), self.assertRaises(M.Refused):
                M.population_projection(changed)
        changed = population()
        changed["terminal_populations"]["UNKNOWN"] = 0
        with self.assertRaises(M.Refused):
            M.population_projection(changed)
        with self.assertRaises(M.Refused):
            M.metric_projection({"submitted": True})

    def test_missing_population_and_negative_exit_are_truthful(self):
        self.assertEqual(M.population_projection(None), {
            "available": False, "unavailable_reason": "POPULATION_NOT_CAPTURED"})
        self.assertEqual(M.numbers({"exit_code": -15}, ("exit_code",)), {"exit_code": -15})
        with self.assertRaises(M.Refused):
            M.number(-15)

    def test_unavailable_storage_retains_null_and_fixed_reason(self):
        self.assertEqual(M.storage_metric({"value": None, "unavailable_reason": "STATISTICS_DISABLED"}),
                         {"value": None, "unavailable_reason": "STATISTICS_DISABLED"})
        with self.assertRaises(M.Refused):
            M.storage_metric({"value": None, "unavailable_reason": None})
        with self.assertRaises(M.Refused):
            M.storage_metric({"value": "secret-fixture", "unavailable_reason": None})

    def test_complete_endpoint_requires_all_original_role_counters(self):
        endpoint = {"phase": "final", "complete": True, "started_ns": 1, "finished_ns": 2,
            "nodes": [{"operator_index": 0, "generation": {"pid": 5, "start_ticks": 10,
                "boot_id": "01234567-0123-0123-0123-0123456789ab"}, "metrics": {}, "health": {},
                "processes": [{"kind": "node", "counters": {}}, {"kind": "engine", "counters": None}],
                "errors": ["PROCESS_COUNTER_UNAVAILABLE"]}]}
        projected = M.endpoint_projection(endpoint)
        self.assertTrue(projected["reported_complete"])
        self.assertFalse(projected["complete"])
        self.assertNotIn(b"01234567-", M.encoded(projected))

    def test_kernel_withheld_process_io_remains_null_with_reason(self):
        endpoint = {"phase": "final", "complete": True, "started_ns": 1, "finished_ns": 2,
            "nodes": [{"operator_index": 0, "generation": {"pid": 5, "start_ticks": 10,
                "boot_id": "01234567-0123-0123-0123-0123456789ab"}, "metrics": {}, "health": {},
                "processes": [{"kind": kind, "counters": {"pid": 5 if kind == "node" else 6,
                    "start_ticks": 10, "user_ticks": 15, "system_ticks": 2, "threads": 1,
                    "rss_bytes": 8192, "io": None, "io_unavailable_reason": "KERNEL_PROCESS_IO_UNAVAILABLE"}}
                    for kind in ("node", "engine")], "errors": []}]}
        projected = M.endpoint_projection(endpoint)
        self.assertTrue(projected["complete"])
        for process in projected["nodes"][0]["processes"]:
            self.assertIsNone(process["counters"]["io"])
            self.assertEqual(process["counters"]["io_unavailable_reason"], "KERNEL_PROCESS_IO_UNAVAILABLE")
            self.assertEqual(process["counters"]["user_ticks"], 15)

    def test_exact_candidate_scan_plan_values_and_unchanged_history(self):
        with tempfile.TemporaryDirectory() as temporary:
            run, evidence = fixture(Path(temporary))
            result = {"status": "FAIL", "stage": "pilot", "planned": 2, "completed_unique": 1,
                "cleanup": "STOPPED", "failure_code": "PRIVATE_UNREVIEWED_DIAGNOSTIC"}
            exported = M.prepare_export(run, result, population(), None, None, evidence)
            candidate = Path(exported["candidate_directory"])
            raw = b"".join(path.read_bytes() for path in candidate.iterdir())
            self.assertNotIn(b"PRIVATE_UNREVIEWED_DIAGNOSTIC", raw)
            self.assertNotIn(str(run.path).encode(), raw)
            self.assertNotIn(b"private-fixture", raw)
            self.assertEqual(len(exported["candidate_files"]), 4)
            for path in candidate.iterdir():
                self.assertEqual(path.stat().st_nlink, 1)
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            verified = {"status": "PASS", "height": 3, "evidence": "evidence/replay"}
            scan = M.prepare_scan(run, verified, candidate, evidence, require_stopped=lambda: True)
            plan = M.read_json(scan["plan_path"])
            self.assertEqual(plan["schema"], "cec-nsr-privacy-plan-v1")
            self.assertEqual(plan["expected_wallet_count"], 2)
            self.assertEqual(Path(plan["history_directory"]), run.path / "evidence/replay/v000")
            values = M.read_json(scan["values_path"])["values"]
            self.assertIn("disposable-fixture-address", values)
            self.assertIn("disposable-fixture-token", values)
            self.assertNotIn("100", values)
            unchanged = M.verify_unchanged(run, scan["snapshot"], require_stopped=lambda: True)
            self.assertEqual(unchanged["before_sha256"], unchanged["after_sha256"])

    def test_original_history_changed_and_new_private_file_are_refused(self):
        for change in ("changed", "created", "deleted"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temporary:
                run, _ = fixture(Path(temporary))
                original = M.history_snapshot(run, require_stopped=lambda: True)
                path = run.path / "validators/v000/metrics-token"
                if change == "changed":
                    put(path, b"different-disposable-fixture-token")
                elif change == "created":
                    put(path.with_name("new-history"), b"fixture")
                else:
                    path.unlink()
                with self.assertRaises(M.Refused):
                    M.verify_unchanged(run, original, require_stopped=lambda: True)

    def test_stop_guards_and_missing_replay_refuse_scanner_preparation(self):
        with tempfile.TemporaryDirectory() as temporary:
            run, evidence = fixture(Path(temporary))
            exported = M.prepare_export(run, {"status": "FAIL"}, None, None, None, evidence)
            candidate = Path(exported["candidate_directory"])
            with self.assertRaisesRegex(M.Refused, "DRIVER_STOP_GUARD_REQUIRED"):
                M.history_snapshot(run)
            with self.assertRaisesRegex(M.Refused, "DRIVER_MUST_BE_STOPPED"):
                M.history_snapshot(run, require_stopped=lambda: False)
            run.alive = True
            with self.assertRaisesRegex(M.Refused, "NATIVE_MUST_BE_STOPPED"):
                M.history_snapshot(run, require_stopped=lambda: True)
            run.alive = False
            with self.assertRaisesRegex(M.Refused, "VERIFIED_REPLAY_REQUIRED"):
                M.prepare_scan(run, None, candidate, evidence, require_stopped=lambda: True)
            self.assertFalse((evidence / "privacy-plan.json").exists())

    def test_symlinks_hardlinks_permissions_duplicates_and_finite_read_bound(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            root.chmod(0o700)
            path = root / "fixture"
            put(path, b"public-boundary")
            with self.assertRaises(M.Refused):
                M.file_record(path, 1)
            link = root / "symlink"
            link.symlink_to(path)
            with self.assertRaises(M.Refused):
                M.file_record(link)
            link.unlink()
            os.link(path, link)
            with self.assertRaises(M.Refused):
                M.file_record(path)
            link.unlink()
            path.chmod(0o644)
            with self.assertRaises(M.Refused):
                M.file_record(path)
            put(path, b'{"x":1,"x":2}')
            with self.assertRaisesRegex(M.Refused, "DUPLICATE_JSON"):
                M.read_json(path)


if __name__ == "__main__":
    unittest.main()
