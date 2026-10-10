"""B2 accounting predicates; real scheduling/transport is exercised in Rust."""
import copy
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import test_llwr_m4_action1_observation as B
C, M, R = B.C, B.M, B.R


class DeliveryAuthorityContracts(unittest.TestCase):
    def setUp(self):
        B.AuthorityContracts.setUp(self)
        self.original=dict(transaction_id_hex='a1'*32,outbox_sha256='b2'*32)
        p=self.root/'original.json';C.atomic(p,self.original)
        self.contract=dict(input=dict(execution_phase=M.DELIVERY_PHASE,delivery_binding=dict(
            prior_final_command=dict(path=str(p),sha256=C.digest(p)))))
        self.trace['binding']=dict(observation_actor_slots=[1,2])
        for ref in self.trace['actual_backend_report_files']:
            ref['post_shutdown']=True
            p=self.root/ref['file'];r=C.read(p);r['actual']['terminal_after_shutdown']=True;C.atomic(p,r,replace=True)
        p=self.root/'reports/1.json';report=C.read(p)
        report['actual'].update(observation_only=False,released_delivery_only=True,
            financial_network_submissions=2,released_delivery_attempts=2,
            released_delivery_submission_overflow=False,
            released_delivery_submissions=[dict(attempt=i,offset_ns=i,**self.original,
                response_class='TRANSPORT_UNKNOWN' if i==1 else 'NODE_ACCEPTED') for i in (1,2)])
        C.atomic(p,report,replace=True)

    def check(self):
        p=self.root/'events.jsonl';p.write_text(''.join(json.dumps(e)+'\n' for e in self.events));p.chmod(0o600)
        return M.authority_evidence(C,self.contract,self.trace,self.root,self.before,self.after)

    def test_exact_retry_count_is_not_new_authorization(self):
        result=self.check()
        self.assertEqual(result['financial_submissions'],2)
        self.assertEqual(result['financial_commands'],0)
        self.assertEqual(result['proof_jobs'],0)
        self.assertTrue(result['exact_original_bytes_only'])

    def test_changed_bytes_and_foreign_transaction_refused(self):
        p=self.root/'reports/1.json';original=C.read(p)
        for field in ('transaction_id_hex','outbox_sha256'):
            bad=copy.deepcopy(original);bad['actual']['released_delivery_submissions'][1][field]='ff'*32
            C.atomic(p,bad,replace=True)
            with self.subTest(field=field),self.assertRaisesRegex(C.Refused,'EXACT_BYTE_DISPATCH'):self.check()

    def test_submission_gaps_overflow_and_unrecorded_attempt_refused(self):
        p=self.root/'reports/1.json';original=C.read(p)
        for change in ('gap','overflow','count'):
            bad=copy.deepcopy(original)
            if change=='gap':bad['actual']['released_delivery_submissions'][1]['attempt']=3
            if change=='overflow':bad['actual']['released_delivery_submission_overflow']=True
            if change=='count':bad['actual']['financial_network_submissions']=3
            C.atomic(p,bad,replace=True)
            with self.subTest(change=change),self.assertRaises(C.Refused):self.check()

    def test_recipient_cannot_deliver(self):
        p=self.root/'reports/2.json';bad=C.read(p);bad['actual']['financial_network_submissions']=1
        C.atomic(p,bad,replace=True)
        with self.assertRaisesRegex(C.Refused,'FINANCIAL_SIDE_EFFECT'):self.check()

    def test_terminal_snapshot_required(self):
        self.trace['actual_backend_report_files'][0].pop('post_shutdown')
        with self.assertRaisesRegex(C.Refused,'TERMINAL_REPORT_REQUIRED'):self.check()

    def test_delivery_scope_cannot_authorize_new_commands(self):
        p=self.root/'reports/1.json';bad=C.read(p);bad['actual']['financial_command_dispatches']=1
        C.atomic(p,bad,replace=True)
        with self.assertRaisesRegex(C.Refused,'FINANCIAL_SIDE_EFFECT'):self.check()

    def test_observation_mode_still_refuses_submissions(self):
        self.contract['input']['execution_phase']=M.PHASE
        with self.assertRaisesRegex(C.Refused,'FINANCIAL_SIDE_EFFECT'):self.check()

    def test_runner_mode_is_separate(self):
        self.assertEqual(R.retained_action_mode(dict(execution_phase=M.DELIVERY_PHASE)),M.DELIVERY_MODE)
        self.assertEqual(R.retained_action_mode(dict(execution_phase=M.PHASE)),M.MODE)


class ControllerExitContracts(unittest.TestCase):
    """Actual outer controller/CLI classification; no native payment fixture."""
    def invoke(self, mode, *, status='PARTIAL', inner_exit=0, failure=None,
               resources_closed=True, remaining=0, census_complete=True,
               cleanup='STOPPED_REAPED', cli=False):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);(root/'evidence').mkdir();output=root/'controller';output.mkdir()
            plan=root/'plan.json';C.atomic(plan,{})
            C.atomic(output/'result.json',dict(status=status,cleanup=cleanup))
            value=dict(attempt_id='component-delivery-exit',attempt_kind='retained_continuation',
                output_directory=str(output),deadlines=dict(whole_seconds=2500),
                _retained_stage_mode=mode)
            args=SimpleNamespace(plan=plan,attempt_ledger=root/'ledger.json',
                descriptor_preflight=root/'descriptor.json')
            receipt=dict(failure=failure,exit_code=inner_exit,resources_closed=resources_closed,
                cleanup=dict(remaining_owned=remaining,census_complete=census_complete))
            supervisor=SimpleNamespace(supervise=lambda *a,**k:copy.deepcopy(receipt))
            with patch.object(C,'enforce_declared_cpu_envelope'),patch.object(C,'runtime_environment',return_value={}), \
                    patch.object(C,'load',return_value=supervisor):
                if not cli:
                    return C.execute_profile(args,value,SimpleNamespace(path=root))
                argv=['candidate','execute','--plan',str(plan),'--attempt-ledger',str(args.attempt_ledger),
                    '--descriptor-preflight',str(args.descriptor_preflight)]
                stdout=io.StringIO()
                with patch.object(sys,'argv',argv),contextlib.redirect_stdout(stdout), \
                        patch.object(C,'execute',side_effect=lambda parsed:C.execute_profile(parsed,value,SimpleNamespace(path=root))):
                    code=C.main()
                return code,json.loads(stdout.getvalue())

    def test_all_retained_modes_accept_clean_scoped_partial(self):
        for mode in (C.RETAINED_MODE,M.MODE,M.DELIVERY_MODE):
            with self.subTest(mode=mode):
                self.assertEqual(self.invoke(mode)['status'],'PARTIAL')

    def test_delivery_cli_returns_zero_for_clean_scoped_partial(self):
        code,result=self.invoke(M.DELIVERY_MODE,cli=True)
        self.assertEqual(code,0)
        self.assertEqual(result['status'],'PARTIAL')
        self.assertEqual(result['cleanup'],'VERIFIED_STOPPED_REAPED')

    def test_delivery_does_not_mask_failed_exit_or_incomplete_cleanup(self):
        cases=[dict(inner_exit=1),dict(failure='CHILD_FAILED'),dict(resources_closed=False),
               dict(remaining=1),dict(census_complete=False),dict(cleanup='FAILED'),
               dict(status='FAIL'),dict(status='PASS')]
        for case in cases:
            with self.subTest(case=case):
                code,result=self.invoke(M.DELIVERY_MODE,cli=True,**case)
                self.assertEqual(code,1)
                self.assertEqual(result['status'],'FAIL')

    def test_ordinary_and_unknown_modes_still_require_pass(self):
        for mode in (None,'UNRECOGNIZED_RETAINED_MODE'):
            with self.subTest(mode=mode):
                self.assertEqual(self.invoke(mode)['status'],'FAIL')
                self.assertEqual(self.invoke(mode,status='PASS')['status'],'PASS')


if __name__=='__main__':unittest.main()
