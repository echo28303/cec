"""B2 accounting predicates; real scheduling/transport is exercised in Rust."""
import copy
import json
import unittest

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


if __name__=='__main__':unittest.main()
