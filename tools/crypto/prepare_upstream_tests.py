#!/usr/bin/env python3
"""Create an isolated authenticated Orchard test target with private-witness access."""
import argparse,pathlib,tarfile,hashlib,json,os,shutil
ROOT=pathlib.Path(__file__).resolve().parents[2]
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--output',default='.local/ironwood-v3-upstream-tests-01')
args=parser.parse_args();OUT=(ROOT/args.output).resolve()
if not OUT.is_relative_to((ROOT/'.local').resolve()) or OUT==(ROOT/'.local').resolve():raise SystemExit('Fresh project-local target required')
if OUT.exists():raise SystemExit('Path exists: inspect evidence and choose a new target explicitly')
os.umask(0o077)
OUT.mkdir(parents=True)
records=[]
for name,version,expected in [('orchard','0.15.5','a3cb2b35534bba3c63fbf640dc6cd9dfd1ece2fae886cdab4ab1f1e380dd6ca1'),('halo2_gadgets','0.5.0','fb2a697cad929f706b7987fe804ad57d43622cd37463ba7e4d662a926fdcfea3')]:
 archive=OUT/f'{name}-{version}.crate'
 cached=[p for p in (pathlib.Path.home()/'.cargo/registry/cache').glob(f'*/{name}-{version}.crate') if hashlib.sha256(p.read_bytes()).hexdigest()==expected]
 if not cached:raise SystemExit(f'Authenticated cached archive missing for {name}')
 shutil.copyfile(cached[0],archive);assert hashlib.sha256(archive.read_bytes()).hexdigest()==expected
 with tarfile.open(archive) as f:f.extractall(OUT,filter='data')
 manifest=OUT/f'{name}-{version}'/'Cargo.toml';manifest.write_text(manifest.read_text()+'\n[workspace]\n')
 lock_name='orchard-tests.Cargo.lock' if name=='orchard' else 'halo2-gadgets-tests.Cargo.lock'
 lock=ROOT/'artifacts/crypto-tooling-locks'/lock_name
 if lock.exists(): (OUT/f'{name}-{version}'/'Cargo.lock').write_bytes(lock.read_bytes())
 records.append(dict(name=name,version=version,archive_sha256=expected,manifest_addition='empty workspace table for isolation'))
p=OUT/'orchard-0.15.5/src/circuit.rs';original=p.read_text()
start=original.index('    fn generate_circuit_instance_inner<');end=original.index('    #[derive(Clone, Copy, Debug, Eq, PartialEq)]\n    enum ProofFixtureEncoding',start)
helper=original[start:end].replace('fn generate_circuit_instance_inner<','fn cec_nonzero_fixture<').replace(') -> (Circuit, Instance) {',') -> (Circuit, Instance, Note) {')
assert helper.count('let note_version = NoteVersion::V2;')==1,'Review upstream fixture note-version change'
helper=helper.replace('let note_version = NoteVersion::V2;','let note_version = NoteVersion::V3;')
needle='        let (_, fvk, spent_note) = Note::dummy(&mut rng, None, note_version);'
assert helper.count(needle)==1,'Review upstream nonzero-fixture change'
helper=helper.replace(needle,needle+'\n        let spent_note=Note::new(spent_note.recipient(),crate::value::NoteValue::from_raw(10),spent_note.rho(),note_version,&mut rng);')
helper=helper.replace('                cross_address_disabled: false,\n            },\n        )','                cross_address_disabled: false,\n            },\n            spent_note,\n        )')
insert=helper+(ROOT/'tools/crypto/upstream_witness_tests.rs').read_text()
p.write_text(original.replace('mod tests {','mod tests {\n'+insert,1));records.append(dict(target='orchard-0.15.5/src/circuit.rs',original_sha256=hashlib.sha256(original.encode()).hexdigest(),insert_sha256=hashlib.sha256(insert.encode()).hexdigest(),result_sha256=hashlib.sha256(p.read_bytes()).hexdigest()))
# The sources remain independent targets, never replacing runtime dependencies.
(OUT/'source-manifest.json').write_text(json.dumps(records,indent=2)+'\n');print(OUT)
