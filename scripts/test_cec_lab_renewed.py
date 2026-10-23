"""Disposable admission checks of actual cec-lab methods; no retained inputs/runtime.

AST loading avoids cec-lab's unrelated top-level Git/support discovery. Only the
artifact-store adapter is replaced; path, pin, schema, review and authority checks
execute their maintained method bodies against owner-only disposable files.
"""
import ast
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import types
import unittest
from unittest import mock


DRIVER = Path(__file__).resolve().with_name("cec-lab")
RENEWED_SELECTION = "native-runtime-rescue-renewed-01.json"
RENEWED_REVIEW = "runtime-selection-review-renewed-01.json"
RENEWED_SELECTION02 = "native-runtime-rescue-renewed-02.json"
RENEWED_REVIEW02 = "runtime-selection-review-renewed-02.json"
RENEWED_SELECTION03 = "native-runtime-rescue-renewed-03.json"
RENEWED_REVIEW03 = "runtime-selection-review-renewed-03.json"
RETAINED_SELECTION = "native-runtime-rescue-renewed-04.json"
RETAINED_REVIEW = "runtime-selection-review-renewed-04.json"
RETAINED_SUCCESSOR_SELECTION = "native-runtime-rescue-renewed-05.json"
RETAINED_SUCCESSOR_REVIEW = "runtime-selection-review-renewed-05.json"


def subject_code():
    tree = ast.parse(DRIVER.read_text(), filename=str(DRIVER))
    names = {"LabError", "require", "digest", "pairs", "read_json", "private"}
    body = [node for node in tree.body
            if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in names]
    assert {node.name for node in body} == names
    run = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "Run")
    methods = [node for node in run.body if isinstance(node, ast.FunctionDef) and node.name in {
        "_select_s23_executables", "checked_s23_authority_validator", "require_s23_runtime_authority"}]
    assert len(methods) == 3
    body.append(ast.ClassDef(name="Run", bases=[], keywords=[], body=methods, decorator_list=[]))
    return compile(ast.fix_missing_locations(ast.Module(body=body, type_ignores=[])), str(DRIVER), "exec")


SUBJECT = subject_code()


class RenewedAdmissionTests(unittest.TestCase):
    def write(self, path, value):
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_bytes(value if isinstance(value, bytes) else json.dumps(value).encode())
        path.chmod(0o600)

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="cec-lab-renewed-")
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name)
        self.root, self.support = base / "cec", base / "cec-support"
        self.control = self.root / ".local/CEC-PNDR/S23/attempt-01/rescue-01/control"
        self.control.mkdir(mode=0o700, parents=True)
        self.run_path = self.control.parent / "n"
        self.run_path.mkdir(mode=0o700)
        scope = {"__file__": str(DRIVER), "Path": Path, "hashlib": hashlib, "json": json,
                 "os": os, "stat": stat, "re": re, "ROOT": self.root,
                 "SUPPORT": self.support, "MAX_LOCAL_PLAN": 4 * 1024 * 1024}
        exec(SUBJECT, scope)
        self.subject = types.SimpleNamespace(**scope)
        self.run = self.subject.Run()
        self.run.path = self.run_path
        self.run.manifest_hash = "1" * 64
        self.run.manifest = {"binaries": {role: {"sha256": str(index) * 64}
            for index, role in enumerate(("engine", "engine_guard", "helper"), 2)}}
        self.run.runtime_selection = None
        self.store = base / "objects"
        self.store.mkdir(mode=0o700)
        self.roles, self.objects = {}, {}
        for role in ("node", "generator", "driver"):
            raw = DRIVER.read_bytes() if role == "driver" else f"inert {role}".encode()
            pin = hashlib.sha256(raw).hexdigest()
            path = self.store / pin
            self.write(path, raw)
            self.roles[role] = {"path": str(path), "sha256": pin}
            self.objects[pin] = path
        source = self.root / "source-fixture.txt"
        self.write(source, b"disposable provenance")
        self.build = {"roles": {
            **copy.deepcopy(self.run.manifest["binaries"]),
            **{role: {"sha256": row["sha256"], "bytes": self.objects[row["sha256"]].stat().st_size}
               for role, row in self.roles.items()}}, "provenance": {"roles": {
            role: {"features": ["pndr-local-network-candidate"],
                   "source_expected": {"C/source-fixture.txt": self.subject.digest(source)}}
            for role in ("node", "generator")}}}

        def verify(pin, size):
            path = self.objects[pin]
            self.assertEqual(path.stat().st_size, size)
            self.assertEqual(self.subject.digest(path), pin)
            return path

        scope["s23_runtime_artifact_store"] = lambda path: types.SimpleNamespace(
            root=self.store, select=lambda build: (None, self.build), verify=verify)
        self.authority_path = self.support / "programs/CEC-PNDR/conformance/s23/RESCUE-AUTHORITY.json"
        self.authority = {
            "execution_authorized": True,
            "selected_root": "C/.local/CEC-PNDR/S23/attempt-01/rescue-01",
            "public_admission": False, "public_tor": False, "real_funds": False,
            "retained_continuations": {"evidence_driven_same_state": True, "maximum": None, "debited": 16},
            "next": {"slice": "S24", "execution_authorized": False},
            "completion_amendment": {"owner_prompt_sha256": "5" * 64},
            "renewed_completion_amendment": {
                "schema": "cec-pndr-s23-renewed-completion-amendment-v1",
                "owner_prompt_sha256": "5" * 64, "attempt13_authorized": True,
                "tail_execution_authorized": True, "new_financial_contexts": False,
                "same_signed_bytes_only": True, "reconciliation_first": True}}
        self.authority["retained_completion_amendment"] = {
            "schema": "cec-pndr-s23-retained-completion-amendment-v1",
            "owner_prompt_sha256": "5" * 64, "attempt16_authorized": True,
            "tail_execution_authorized": True, "new_financial_contexts": False,
            "same_signed_bytes_only": True, "reconciliation_first": True}
        self.write(self.authority_path, self.authority)

    def select(self, selection=RENEWED_SELECTION, review=RENEWED_REVIEW, *, explicit=True, validator_sha=None):
        reviewed = {"status": "PASS", "runtime_build_id": "6" * 64,
                    "owner_prompt_sha256": "5" * 64,
                    "selected_roles": {role: row["sha256"] for role, row in self.roles.items()}}
        if validator_sha is not None:
            reviewed["gated_authority_validator_sha256"] = validator_sha
        review_path = self.control / review
        self.write(review_path, reviewed)
        value = {"schema": "cec-pndr-s23-executable-selection-v1", "run": str(self.run_path),
                 "original_manifest_sha256": self.run.manifest_hash, "runtime_build_id": "6" * 64,
                 "artifact_store": str(self.store), "owner_prompt_sha256": "5" * 64,
                 "reviewed_selection_sha256": self.subject.digest(review_path), "roles": self.roles}
        if explicit:
            value["reviewed_selection_file"] = review
        path = self.control / selection
        self.write(path, value)
        self.run._select_s23_executables(path, self.subject.digest(path))
        return path

    def test_exact_renewed_pair_and_authority(self):
        for selection,review in ((RENEWED_SELECTION,RENEWED_REVIEW), (RENEWED_SELECTION02,RENEWED_REVIEW02),
                                 (RENEWED_SELECTION03,RENEWED_REVIEW03), (RETAINED_SELECTION,RETAINED_REVIEW),
                                 (RETAINED_SUCCESSOR_SELECTION,RETAINED_SUCCESSOR_REVIEW)):
            with self.subTest(selection=selection):
                selected = self.select(selection,review)
                self.assertEqual(self.run.runtime_selection["path"], str(selected))
                self.assertEqual(self.run._runtime_binaries, self.roles)
                self.run.require_s23_runtime_authority()

    def test_exact_storage_recovery_pairs_pin_validator_and_reject_crossed_reviews(self):
        source=self.support/'programs/CEC-PNDR/conformance/s23/gated_completion_authority.py'
        self.write(source,b'inert source pin, never imported by selection')
        for generation in ('03', '04', '05', '06', '07', '08', '09', '10'):
            name=f'native-runtime-gated-storage-recovery-{generation}.json'
            review=f'runtime-selection-review-gated-storage-recovery-{generation}.json'
            validator_sha=self.subject.digest(source) if generation in ('08','09','10') else '9'*64
            path=self.select(name,review,validator_sha=validator_sha)
            self.assertEqual(self.run.runtime_selection['path'],str(path))
            self.assertEqual(self.run._runtime_binaries,self.roles)
            self.assertEqual(self.run.runtime_selection['gated_authority_validator_sha256'],validator_sha)
            for other in ('01', '03', '04', '05', '06', '07', '08', '09', '10'):
                if other == generation:
                    continue
                with self.subTest(generation=generation,other=other),self.assertRaises(self.subject.LabError):
                    self.select(name,f'runtime-selection-review-gated-storage-recovery-{other}.json',validator_sha=validator_sha)
            with self.assertRaisesRegex(self.subject.LabError,'S23_GATED_AUTHORITY_VALIDATOR_PIN'):
                self.select(name,review)
        with self.assertRaises(self.subject.LabError):
            self.select('native-runtime-gated-storage-recovery-11.json',
                        'runtime-selection-review-gated-storage-recovery-11.json',validator_sha='9'*64)

    def test_runtime10_current_pin_is_checked_before_reservation_with_finite_host_and_tor_pairs(self):
        source=self.support/'programs/CEC-PNDR/conformance/s23/gated_completion_authority.py'
        self.write(source,b'current reviewed authority source; pure pin check only')
        pin=self.subject.digest(source)
        path=self.select('native-runtime-gated-storage-recovery-10.json',
            'runtime-selection-review-gated-storage-recovery-10.json',validator_sha=pin)
        self.assertEqual(self.run.checked_s23_authority_validator(),source)
        self.assertFalse((source.parent/'GATED-COMPLETION-AUTHORITY.json').exists())
        # Exercise the real Host pair checker against this actual selected file.
        with mock.patch.object(sys,'path',[str(DRIVER.parent),*sys.path]):
            import cec_host
        runtime_path=self.control/'runtime-gated-storage-recovery-10.json'
        config={'schema':'cec-pndr-s23-rescue-runtime-v1','root':str(self.control.parent),
            'run':str(self.run_path),'private_api_root':str(self.control.parent/'a'),
            'runtime_selection':str(path),'runtime_selection_sha256':self.subject.digest(path)}
        self.write(runtime_path,config)
        runtime={'path':str(runtime_path),'sha256':self.subject.digest(runtime_path)}
        manifest={'roles':{'validator':{'run':str(self.run_path),'operator_index':0,
            'manifest_sha256':self.run.manifest_hash}}}
        selected={'path':str(path),'sha256':self.subject.digest(path)}
        with mock.patch.object(cec_host,'S23_NODE_TRACE_RUN',self.run_path):
            self.assertEqual(cec_host.checked_s23_retained_runtime(manifest,selected,runtime),runtime)
            with self.assertRaises(cec_host.Refused):
                cec_host.checked_s23_retained_runtime(manifest,dict(selected,path=str(self.control/'native-runtime-gated-storage-recovery-06.json')),runtime)
        # Run the actual pure profile function with inert constants; no paths read.
        tor_path=DRIVER.with_name('cec_s23_gated_tor.py')
        node=next(n for n in ast.parse(tor_path.read_bytes()).body if isinstance(n,ast.FunctionDef) and n.name=='recovery_profile')
        scope={'Path':Path,'re':re,'tor':types.SimpleNamespace(require=self.subject.require),
            'RECOVERY_SESSIONS':Path('/component/sessions'),'ORIGINAL':Path('/component/original'),
            'FINANCIAL':{'receive20':('receive-accounting',),'cold21':('cold',)},
            'PROFILES':{'receive20':{},'cold21':{},'observer':{}}}
        exec(compile(ast.Module(body=[node],type_ignores=[]),str(tor_path),'exec'),scope)
        for index,generation in ((17,'06'),(18,'06'),(19,'07'),(20,'08'),(21,'08'),(22,'09')):
            profile=scope['recovery_profile'](Path(f'/component/sessions/storage-recovery-{index:04}/tor-selection.json'),'receive-accounting')
            self.assertEqual(profile['runtime_config'].name,f'runtime-gated-storage-recovery-{generation}.json')
        # Actual Run selection and live launch share the same source-pin refusal.
        self.write(source,b'changed source requires a new reviewed selection')
        for check in (self.run.checked_s23_authority_validator,self.run.require_s23_runtime_authority):
            with self.assertRaisesRegex(self.subject.LabError,'S23_GATED_AUTHORITY_VALIDATOR_CHANGED'):check()
        support=DRIVER.parent.parent.parent/'cec-support/programs/CEC-PNDR/conformance/s23'
        with mock.patch.object(sys,'path',[str(support),*sys.path]):
            import gated_complete as controller
            import test_gated_complete as controls
            import test_gated_completion_authority as fixtures
        ledger=fixtures.storage_fixture()[0];helper=fixtures.ReservedStorageRecoveryTests()
        while ledger['stage']!='receive-accounting':ledger=helper.advance(ledger)
        adapter=controls.MockRecoveryRuntime(ledger)
        adapter.recovery_preflight=lambda *unused:self.select('native-runtime-gated-storage-recovery-10.json',
            'runtime-selection-review-gated-storage-recovery-10.json',validator_sha=pin)
        before=adapter.raw
        with self.assertRaisesRegex(self.subject.LabError,'S23_GATED_AUTHORITY_VALIDATOR_CHANGED'):
            controller.run_recovery_stage(before,'receive-accounting',adapter.read_recovery_admission('receive-accounting'),adapter)
        self.assertEqual(adapter.raw,before)
        self.assertNotIn('persist',adapter.calls);self.assertNotIn('services',adapter.calls)
        # Read-only historical construction is retained; current launch is not.
        for generation in ('06','07'):
            self.select(f'native-runtime-gated-storage-recovery-{generation}.json',
                f'runtime-selection-review-gated-storage-recovery-{generation}.json',validator_sha=pin)
            with self.assertRaisesRegex(self.subject.LabError,'S23_GATED_AUTHORITY_VALIDATOR_CHANGED'):
                self.run.checked_s23_authority_validator()

    def test_storage03_rechecks_generator_embedded_driver_source_provenance(self):
        driver=self.root/'scripts/cec-lab'
        self.write(driver,b'disposable embedded driver source')
        self.build['provenance']['roles']['generator']['source_expected']={
            'C/scripts/cec-lab':self.subject.digest(driver)}
        self.select('native-runtime-gated-storage-recovery-03.json',
                    'runtime-selection-review-gated-storage-recovery-03.json',validator_sha='9'*64)
        self.write(driver,b'changed maintained driver requires matching generator provenance')
        with self.assertRaisesRegex(self.subject.LabError,'S23_RUNTIME_SOURCE_CHANGED'):
            self.select('native-runtime-gated-storage-recovery-03.json',
                        'runtime-selection-review-gated-storage-recovery-03.json',validator_sha='9'*64)

    def test_cross_pairs_and_unrelated_review_names_refuse(self):
        for selection, review, code in (
            (RENEWED_SELECTION, "runtime-selection-review-09.json", "S23_RENEWED_RUNTIME_REVIEW_FILE"),
            ("native-runtime-rescue-completion-09.json", RENEWED_REVIEW, "S23_RUNTIME_REVIEW_FILE"),
            (RENEWED_SELECTION, "runtime-selection-review-renewed-02.json", "S23_RUNTIME_REVIEW_FILE"),
            (RENEWED_SELECTION, "unrelated-review.json", "S23_RUNTIME_REVIEW_FILE"),
            (RENEWED_SELECTION02, RENEWED_REVIEW, "S23_RUNTIME_REVIEW_FILE"),
            (RENEWED_SELECTION02, "runtime-selection-review-09.json", "S23_RENEWED_RUNTIME_REVIEW_FILE"),
            (RENEWED_SELECTION03, RENEWED_REVIEW02, "S23_RUNTIME_REVIEW_FILE"),
            (RETAINED_SUCCESSOR_SELECTION, RETAINED_REVIEW, "S23_RUNTIME_REVIEW_FILE"),
            (RETAINED_SELECTION, RETAINED_SUCCESSOR_REVIEW, "S23_RUNTIME_REVIEW_FILE"),
            (RENEWED_SELECTION03, "runtime-selection-review-09.json", "S23_RENEWED_RUNTIME_REVIEW_FILE"),
            ("native-runtime-rescue-renewed-06.json", "runtime-selection-review-renewed-06.json", "S23_RENEWED_RUNTIME_SELECTION"),
        ):
            with self.subTest(selection=selection, review=review):
                with self.assertRaisesRegex(self.subject.LabError, "^" + code + "$"):
                    self.select(selection, review)
        with self.assertRaisesRegex(self.subject.LabError, "^S23_RENEWED_RUNTIME_REVIEW_FILE$"):
            self.select(review="runtime-selection-review.json", explicit=False)
        with self.assertRaisesRegex(self.subject.LabError, "^S23_RENEWED_RUNTIME_REVIEW_FILE$"):
            self.select(RENEWED_SELECTION02, "runtime-selection-review.json", explicit=False)

    def test_prospective_selection_requires_renewed_authority(self):
        self.select(RENEWED_SELECTION03,RENEWED_REVIEW03)
        original = copy.deepcopy(self.authority)
        original["completion_amendment"]["owner_prompt_sha256"] = "wrong"
        self.write(self.authority_path, original)
        self.run.require_s23_runtime_authority()
        del original["renewed_completion_amendment"]
        self.write(self.authority_path, original)
        with self.assertRaisesRegex(self.subject.LabError, "^S23_RENEWED_RUNTIME_AUTHORITY$"):
            self.run.require_s23_runtime_authority()

    def test_prospective_selection_preserves_strict_current_source_binding(self):
        self.write(self.root/"source-fixture.txt", b"changed disposable provenance")
        with self.assertRaisesRegex(self.subject.LabError, "^S23_RUNTIME_SOURCE_CHANGED$"):
            self.select(RENEWED_SELECTION03,RENEWED_REVIEW03)

    def test_renewed_amendment_flags_and_prompt_required(self):
        self.select()
        amendment = self.authority["renewed_completion_amendment"]
        for key, value in amendment.items():
            for missing in (True, False):
                with self.subTest(key=key, missing=missing):
                    changed = copy.deepcopy(self.authority)
                    if missing:
                        del changed["renewed_completion_amendment"][key]
                    else:
                        changed["renewed_completion_amendment"][key] = not value if type(value) is bool else "wrong"
                    self.write(self.authority_path, changed)
                    code = "S23_RUNTIME_AUTHORITY" if key == "owner_prompt_sha256" else "S23_RENEWED_RUNTIME_AUTHORITY"
                    with self.assertRaisesRegex(self.subject.LabError, "^" + code + "$"):
                        self.run.require_s23_runtime_authority()
        changed = copy.deepcopy(self.authority)
        del changed["renewed_completion_amendment"]
        self.write(self.authority_path, changed)
        with self.assertRaisesRegex(self.subject.LabError, "^S23_RENEWED_RUNTIME_AUTHORITY$"):
            self.run.require_s23_runtime_authority()

    def test_common_scope_flags_remain_required(self):
        self.select()
        mutations = [
            ("execution_authorized", False), ("selected_root", "replacement"),
            ("public_admission", True), ("public_tor", True), ("real_funds", True),
            ("retained_continuations", {"evidence_driven_same_state": True, "maximum": 1}),
            ("retained_continuations", {"evidence_driven_same_state": False, "maximum": None}),
            ("next", {"slice": "S24", "execution_authorized": True}),
        ]
        for key, value in mutations:
            for missing in (True, False):
                with self.subTest(key=key, missing=missing):
                    changed = copy.deepcopy(self.authority)
                    if missing:
                        del changed[key]
                    else:
                        changed[key] = value
                    self.write(self.authority_path, changed)
                    with self.assertRaisesRegex(self.subject.LabError, "^S23_RUNTIME_AUTHORITY$"):
                        self.run.require_s23_runtime_authority()

    def test_old_completion_and_default_review_remain_unchanged(self):
        for review, explicit in (("runtime-selection-review-09.json", True),
                                 ("runtime-selection-review.json", False)):
            with self.subTest(review=review):
                self.select("native-runtime-rescue-completion-09.json", review, explicit=explicit)
                old = copy.deepcopy(self.authority)
                del old["renewed_completion_amendment"]
                self.write(self.authority_path, old)
                self.run.require_s23_runtime_authority()
                old["completion_amendment"]["owner_prompt_sha256"] = "wrong"
                self.write(self.authority_path, old)
                with self.assertRaisesRegex(self.subject.LabError, "^S23_RUNTIME_AUTHORITY$"):
                    self.run.require_s23_runtime_authority()

    def test_retained_selection_requires_new_amendment_and_preserves_counter(self):
        self.select(RETAINED_SELECTION, RETAINED_REVIEW)
        for key in self.authority["retained_completion_amendment"]:
            changed = copy.deepcopy(self.authority)
            del changed["retained_completion_amendment"][key]
            self.write(self.authority_path, changed)
            code = "S23_RUNTIME_AUTHORITY" if key == "owner_prompt_sha256" else "S23_RETAINED_RUNTIME_AUTHORITY"
            with self.subTest(key=key), self.assertRaisesRegex(self.subject.LabError, "^" + code + "$"):
                self.run.require_s23_runtime_authority()
        for count in (14, True, 0x100000000):
            changed = copy.deepcopy(self.authority)
            changed["retained_continuations"]["debited"] = count
            self.write(self.authority_path, changed)
            with self.subTest(count=count), self.assertRaisesRegex(self.subject.LabError, "^S23_RETAINED_RUNTIME_AUTHORITY$"):
                self.run.require_s23_runtime_authority()
        changed = copy.deepcopy(self.authority)
        changed["retained_continuations"]["debited"] = 25
        # Older amendments stay historical; only the new one binds renewed04.
        changed["renewed_completion_amendment"]["owner_prompt_sha256"] = "historical"
        self.write(self.authority_path, changed)
        self.run.require_s23_runtime_authority()

    def test_retained_successor_preserves_prior_debit_before_next_launch(self):
        self.select(RETAINED_SUCCESSOR_SELECTION, RETAINED_SUCCESSOR_REVIEW)
        self.run.require_s23_runtime_authority()
        changed = copy.deepcopy(self.authority)
        changed["retained_continuations"]["debited"] = 15
        self.write(self.authority_path, changed)
        with self.assertRaisesRegex(self.subject.LabError, "^S23_RETAINED_RUNTIME_AUTHORITY$"):
            self.run.require_s23_runtime_authority()

    def test_no_selection_needs_no_new_authority(self):
        self.authority_path.unlink()
        self.run.require_s23_runtime_authority()

    def test_real_v3_audit_and_read_cannot_use_historical_financial_runtime(self):
        support = DRIVER.parent.parent.parent / 'cec-support/programs/CEC-PNDR/conformance/s23'
        with mock.patch.object(sys, 'path', [str(support), *sys.path]):
            import gated_completion_authority as authority
            import test_gated_completion_authority as fixtures
        here = self.support / 'programs/CEC-PNDR/conformance/s23'
        source = here / 'gated_completion_authority.py'
        self.write(source, (support / source.name).read_bytes())
        self.run.require_s23_runtime_authority.__func__.__globals__['importlib'] = importlib
        selected = self.control / 'native-runtime-gated-completion-01.json'
        recovery_selected = self.control / 'native-runtime-gated-storage-recovery-01.json'
        recovery_selected03 = self.control / 'native-runtime-gated-storage-recovery-03.json'
        recovery_selected04 = self.control / 'native-runtime-gated-storage-recovery-04.json'
        recovery_selected05 = self.control / 'native-runtime-gated-storage-recovery-05.json'
        recovery_selected06 = self.control / 'native-runtime-gated-storage-recovery-06.json'
        recovery_selected07 = self.control / 'native-runtime-gated-storage-recovery-07.json'
        recovery_selected08 = self.control / 'native-runtime-gated-storage-recovery-08.json'
        for path in (selected, recovery_selected, recovery_selected03, recovery_selected04, recovery_selected05, recovery_selected06, recovery_selected07, recovery_selected08):
            self.write(path, b'inert exact selection for admission-only test')
        pin = self.subject.digest(selected)

        def check(value, path, prompt):
            self.run.runtime_selection = {'path': str(path), 'sha256': pin,
                'owner_prompt_sha256': prompt,
                'gated_authority_validator_sha256': self.subject.digest(source)}
            raw = authority.encoded(value)
            self.write(self.control / 'gated-completion-authority.json', raw)
            self.write(here / 'GATED-COMPLETION-AUTHORITY.json', raw)
            self.run.require_s23_runtime_authority()

        # A real historical v2 financial reservation retains its admission.
        old = fixtures.StartupRecoveryTests().advance(fixtures.startup_fixture()[0])
        admission = fixtures.startup_admission(old,
            bindings=dict(old['bindings'], runtime_selection_sha256=pin))
        historical = authority.reserve(authority.encoded(old), 'completion', authority.encoded(admission))
        check(historical, selected, historical['user_prompt_sha256'])

        _, _, args, kwargs = fixtures.storage_fixture()
        kwargs['bindings']['runtime_selection_sha256'] = pin
        value = authority.storage_recovery_successor(*args, **kwargs)
        for stage in ('storage-audit', 'recovery-observation', 'completion'):
            running = authority.reserve_recovery(authority.encoded(value), stage,
                authority.encoded(fixtures.storage_admission(value)))
            # These are otherwise matching old prompt/runtime/debit identities;
            # the historical runtime must refuse the entire new schema.
            with self.subTest(stage=stage), self.assertRaisesRegex(
                    self.subject.LabError, '^S23_GATED_RUNTIME_AUTHORITY$'):
                check(running, selected, running['user_prompt_sha256'])
            prompt = running['storage_recovery']['user_prompt_sha256']
            for path in (recovery_selected,recovery_selected03,recovery_selected04,recovery_selected05,recovery_selected06,recovery_selected07,recovery_selected08):
                if stage == 'completion':
                    check(running,path,prompt)
                else:
                    with self.subTest(recovery=stage,selection=path.name), self.assertRaisesRegex(
                            self.subject.LabError, '^S23_STORAGE_RECOVERY_RUNTIME_AUTHORITY$'):
                        check(running,path,prompt)
            value = authority.finish_recovery(authority.encoded(running),
                authority.encoded(fixtures.storage_result(running)))


if __name__ == "__main__":
    unittest.main()
