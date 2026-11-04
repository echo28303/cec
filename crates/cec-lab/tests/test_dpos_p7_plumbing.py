"""P7 startup selection refusals; no native keys, proofs, or services."""
import copy
import hashlib
import importlib.machinery
import importlib.util
import os
from pathlib import Path
import unittest
import tempfile
import shutil
import subprocess
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
os.environ['CEC_LAB_REPOSITORY'] = str(ROOT)
loader = importlib.machinery.SourceFileLoader('p7_plumbing_lab', str(ROOT/'scripts/cec-lab'))
spec = importlib.util.spec_from_loader(loader.name, loader)
lab = importlib.util.module_from_spec(spec)
loader.exec_module(lab)

class P7Plumbing(unittest.TestCase):
    def test_p7_exact_topology_root_and_profile_exclusion(self):
        self.assertTrue(lab._current_local_topology({'validator_count':4,'dpos_p7':{}}))
        for count in (True,1,3,9):
            self.assertFalse(lab._current_local_topology({'validator_count':count,'dpos_p7':{}}))
        for profile in ('dpos_i5','dpos_p3','dpos_p5','dpos_p6'):
            self.assertFalse(lab._current_local_topology({'validator_count':4,'dpos_p7':{},profile:{}}))
            self.assertFalse(lab.matches_guarded_engine_provenance(lab.guarded_engine_provenance(**{profile:True}),dpos_p7=True))
        self.assertTrue(lab.p7_run_path(ROOT/'.local/CEC-DPoS/S05-P7/run-01/native'))
        for profile in ('S05-P3','S05-P5','S05-P6'):
            self.assertFalse(lab.p7_run_path(ROOT/'.local/CEC-DPoS'/profile/'run-01/native'))

    def test_absent_guard_pin_refuses_before_candidate_read(self):
        with patch.object(lab,'DPOS_P7_GUARD_CANDIDATE_SHA256',None):
            with self.assertRaisesRegex(lab.LabError,'REVIEWED_GUARD_PIN_REQUIRED'):
                lab.reviewed_guard_candidate(Path('/does-not-exist'),dpos_p7=True)

    def test_current_compiled_profile_field_is_required(self):
        hashes={name:hashlib.sha256(name.encode()).hexdigest() for name in lab.PROFILE_FILES}
        value={'schema':'cec-lab-profile-identity-v1','profile_name':lab.ACTIVE_PROFILE_NAME,
            'profile_id_hex':'11'*32,'dpos_i5_local_profile_hex':'22'*32,
            'dpos_p3_local_profile_hex':'33'*32,'dpos_p5_local_profile_hex':'44'*32,
            'dpos_p6_local_profile_hex':'55'*32,'dpos_p7_local_profile_hex':'66'*32,'dpos_p9_local_profile_hex':'77'*32,'dpos_p10_local_profile_hex':'88'*32,'dpos_p11_local_profile_hex':'99'*32,'nam_s10_local_profile_hex':'aa'*32,
            'nam_s12_local_profile_hex':'bb'*32,'nam_s12_service_capacity_hex':'cc'*32,
            'artifact_sha256':hashes,'driver_sha256':lab.digest(Path(lab.__file__))}
        lab.validate_profile_identity(value,hashes)
        for invalid in (None,True,'ab'*31,'GG'*32):
            bad=copy.deepcopy(value);bad['dpos_p7_local_profile_hex']=invalid
            with self.assertRaises(lab.LabError):lab.validate_profile_identity(bad,hashes)
        del value['dpos_p7_local_profile_hex']
        with self.assertRaises(lab.LabError):lab.validate_profile_identity(value,hashes)

    def test_node_correction_rejects_foreign_run_before_reading_selection(self):
        run=lab.Run.__new__(lab.Run)
        run.path=ROOT/'.local/CEC-DPoS/S05-P6/run-01/native'
        run._dpos_p7=True
        run._context=None
        run.runtime_selection=None
        run._s28_node_selection=None
        run._nam_supply_controller=None
        with patch.object(lab,'s28_node_selection_json') as read:
            with self.assertRaisesRegex(lab.LabError,'P7_NODE_SELECTION_SCOPE'):
                run._select_p7_node(Path('/does-not-exist'),'11'*32)
            read.assert_not_called()
        retained_root=Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source')
        with patch.object(lab,'ROOT',retained_root):
            run.path=retained_root/'.local/CEC-DPoS/S05-P7/run-01/native'
            with self.assertRaisesRegex(lab.LabError,'P7_NODE_SELECTION_PATH'):
                run._select_p7_node(Path('/does-not-exist'),'11'*32)
        foreign_root=Path('/unapproved-checkout')
        with patch.object(lab,'ROOT',foreign_root), patch.object(lab,'s28_node_selection_json') as read:
            run.path=foreign_root/'.local/CEC-DPoS/S05-P7/run-01/native'
            with self.assertRaisesRegex(lab.LabError,'P7_NODE_SELECTION_SCOPE'):
                run._select_p7_node(run.path.parent/'correction-node-selection.json','11'*32)
            read.assert_not_called()
        run.path=ROOT/'.local/CEC-DPoS/S05-P7/run-01/native'
        run._dpos_p7=False
        with self.assertRaisesRegex(lab.LabError,'P7_NODE_SELECTION_SCOPE'):
            run._select_p7_node(run.path.parent/'correction-node-selection.json','11'*32)

    def test_node_correction_requires_stopped_native_processes(self):
        run=lab.Run.__new__(lab.Run)
        run._p7_node_selection={'path':'unused','sha256':'11'*32}
        run.check_process=lambda row:row['live']
        with patch.object(run,'_select_p7_node') as select:
            with self.assertRaisesRegex(lab.LabError,'P7_NODE_SELECTION_REQUIRES_STOPPED_RUN'):
                run._prepare_p7_node([{'live':True}])
            select.assert_not_called()

    def test_node_correction_uses_only_exact_immutable_selected_node(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory=Path(temporary)/'bin';directory.mkdir(mode=0o700)
            sha=hashlib.sha256(b'bounded-node-fixture').hexdigest()
            node=directory/('cec-node-p7-'+sha)
            node.write_bytes(b'bounded-node-fixture')
            node.chmod(0o500)
            row={'path':str(node),'sha256':lab.digest(node),'bytes':node.stat().st_size}
            run=lab.Run.__new__(lab.Run)
            run.path=Path(temporary)
            run._p7_node_selection={'value':{'roles':{'node':row}},'node_path':str(node)}
            run.manifest={'binaries':{'engine':{'file':'original-engine','sha256':'22'*32}}}
            self.assertEqual(run.binary('node'),str(node))
            self.assertEqual(run.binary_sha256('node'),row['sha256'])
            self.assertEqual(run.binary('engine'),str(Path(temporary)/'original-engine'))
            self.assertEqual(run.binary_sha256('engine'),'22'*32)
            node.chmod(0o700)
            with self.assertRaisesRegex(lab.LabError,'P7_NODE_OBJECT_CHANGED'):
                run.binary('node')
            node.write_bytes(b'changed-node-fixture')
            node.chmod(0o500)
            with self.assertRaisesRegex(lab.LabError,'P7_NODE_OBJECT_CHANGED'):
                run.binary('node')

    def test_node_correction_copy_satisfies_real_process_ownership_without_overwriting_original(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            directory=root/'bin';directory.mkdir(mode=0o700)
            original=directory/'cec-node';original.write_bytes(b'original retained node')
            artifact=root/'sleep-object';shutil.copyfile('/usr/bin/sleep',artifact);artifact.chmod(0o500)
            row={'path':str(artifact),'sha256':lab.digest(artifact),'bytes':artifact.stat().st_size}
            target=directory/('cec-node-p7-'+row['sha256'])
            selected={'path':'checked-selection','sha256':'11'*32,'node_path':str(target),
                'value':{'artifact_store':str(root/'artifacts'),'roles':{'node':row}}}
            run=lab.Run.__new__(lab.Run);run.path=root;run._p7_node_selection=selected
            class FixtureStore:
                def materialize(self,sha,path,size):
                    self_test.assertEqual((sha,size),(row['sha256'],row['bytes']))
                    with path.open('xb') as out:out.write(artifact.read_bytes())
                    path.chmod(0o500)
            self_test=self
            with patch.object(run,'_select_p7_node'),patch.object(lab,'s28_node_artifact_store',return_value=FixtureStore()):
                run._prepare_p7_node([])
                run._prepare_p7_node([])  # Existing exact object is reused, never overwritten.
            self.assertEqual(run.binary('node'),str(target))
            self.assertEqual(original.read_bytes(),b'original retained node')
            process=subprocess.Popen([str(target),'30'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            try:
                fields=Path(f'/proc/{process.pid}/stat').read_text().rsplit(')',1)[1].split()
                record={'pid':process.pid,'start_ticks':fields[19],
                    'boot_id':Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                    'executable':str(target),'argv':[str(target),'30'],'terminal':None}
                self.assertTrue(run.check_process(record))
            finally:
                process.terminate();process.wait(timeout=5)
            self.assertEqual(original.read_bytes(),b'original retained node')

if __name__=='__main__':unittest.main()
