"""Synthetic negative contracts; genuine signed replay is a separate integration gate."""
import hashlib
import importlib.machinery
import importlib.util
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
loader = importlib.machinery.SourceFileLoader('healthy_finalizer_tests', str(ROOT/'scripts/cec-llwr-native-finalizer.py'))
spec = importlib.util.spec_from_loader(loader.name, loader)
f = importlib.util.module_from_spec(spec)
loader.exec_module(f)


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class HealthyFinalizerTests(unittest.TestCase):
    def exercise(self, mutation=None, observational=False):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = base/'source'; source.mkdir()
            (source/'scripts').mkdir()
            pilot = source/'scripts/cec-llwr-two-payment-pilot.py'; pilot.write_text('synthetic fixture\n')
            output = base/'output'; output.mkdir()
            report = output/'M5/plans/trace/m5-independent'; report.mkdir(parents=True)
            observed, payments, files = [], {}, {}
            for i in range(16):
                tx = f'{i+1:064x}'; nf = f'{i+101:064x}'; commitment = f'{i+201:064x}'
                amount = 100-i%8
                input_nf = f'{i+100:064x}'
                observed.append(dict(tx_id_hex=tx))
                payments[tx] = dict(payment_sha256=f'{i+301:064x}', fee_atomic=1,
                                    nullifiers=[input_nf], commitments=[commitment], height=2)
                command = dict(transaction_id_hex=tx,outbox_sha256=payments[tx]['payment_sha256'],
                    owned_input_count=1,authenticated_spent_count=1,input_spenders_hex=[tx],
                    input_nullifiers_hex=[input_nf],payment_amount_atomic=amount,change_amount_atomic=0,
                    fee_atomic=1,owned_input_value_atomic=str(amount+1), input_origins_hex=[f'{i:064x}'])
                recipient = dict(verified_height=2,private_scan_height=2,state_hash_hex='a'*64,
                    notes=[dict(origin_hex=tx,value_atomic=amount,commitment_hex=commitment,
                         witness_verified=True,spent_by_hex=None,reserved=False,sealed=False,nullifier_hex=nf)])
                files[f'{i}-command.json'] = command
                files[f'{i}-recipient.json'] = recipient
            if mutation: mutation(files)
            for name,value in files.items():
                (report/name).write_text(json.dumps(value))
            (output/'M5/private-observations.json').write_text(json.dumps(observed))
            read = lambda p: json.loads(Path(p).read_bytes())
            supervisor = SimpleNamespace(read_json=lambda p,**kw:(read(p),digest(p)),
                observe=lambda p,**kw:(digest(p),None),publish=lambda p,v:Path(p).write_text(json.dumps(v)))
            module = SimpleNamespace(read=read)
            config = dict(source_pins=[dict(path=str(pilot),sha256=digest(pilot))])
            final = base/'final'; final.mkdir()
            with patch.object(f,'ROOT',source), patch.object(f,'load',return_value=SimpleNamespace(payloads=lambda *_:payments)):
                if observational:
                    return f.verify_healthy_m5(config,supervisor,module,dict(output_directory=str(output),timing_policy="completion-observation-v1"),
                        dict(cells=[dict(id="M5",status="FAIL",target_status="FAIL",completion_status="COMPLETE",execution_status="COMPLETE")]),
                        base,dict(height=2,verified=dict(state_hash_hex="a"*64)),final,10**20)
                return f.healthy_m5_inspections(config,supervisor,module,dict(output_directory=str(output)),
                    base,dict(height=2,verified=dict(state_hash_hex='a'*64)),final,10**20)

    def test_complete_synthetic_contract_has_sixteen_payments_fourteen_edges(self):
        result = self.exercise()
        self.assertEqual((result['payments'],result['dependent_edges']),(16,14))

    def test_late_completed_m5_runs_actual_independent_all_sixteen_checks(self):
        self.assertEqual(self.exercise(observational=True)["dependent_edges"],14)
        with self.assertRaisesRegex(f.Refused,"SIGNED_RECIPIENT_SPENDABILITY"):
            self.exercise(lambda files:files["15-recipient.json"]["notes"][0].update(reserved=True),observational=True)

    def test_legacy_m5_target_failure_does_not_claim_completion(self):
        native=dict(cells=[dict(id="M5",status="FAIL",completion_status="COMPLETE")])
        self.assertFalse(f.healthy_m5_required({},native))
        self.assertTrue(f.healthy_m5_required(dict(timing_policy="completion-observation-v1"),native))
        native["cells"][0]["completion_status"]="INCOMPLETE"
        self.assertFalse(f.healthy_m5_required(dict(timing_policy="completion-observation-v1"),native))

    def test_wrong_predecessor_refused(self):
        with self.assertRaisesRegex(f.Refused,'EXACT_SUCCESSOR_INPUT'):
            self.exercise(lambda files:files['1-command.json'].update(input_origins_hex=['f'*64]))

    def test_wrong_signed_payment_bytes_refused(self):
        with self.assertRaisesRegex(f.Refused,'SIGNED_CONSERVATION'):
            self.exercise(lambda files:files['0-command.json'].update(outbox_sha256='f'*64))

    def test_wrong_authenticated_recipient_state_refused(self):
        with self.assertRaisesRegex(f.Refused,'SIGNED_CURSOR_DISAGREEMENT'):
            self.exercise(lambda files:files['0-recipient.json'].update(state_hash_hex='f'*64))

    def test_missing_inspection_refused(self):
        with self.assertRaises(FileNotFoundError):
            self.exercise(lambda files:files.pop('0-command.json'))

    def test_unspendable_recipient_refused(self):
        def change(files): files['0-recipient.json']['notes'][0]['reserved']=True
        with self.assertRaisesRegex(f.Refused,'SIGNED_RECIPIENT_SPENDABILITY'):
            self.exercise(change)


if __name__ == '__main__': unittest.main()
