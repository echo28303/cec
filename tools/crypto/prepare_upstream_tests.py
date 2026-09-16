#!/usr/bin/env python3
"""Create an isolated authenticated Orchard test target with private-witness access."""
import pathlib,tarfile,hashlib,json,urllib.request
ROOT=pathlib.Path(__file__).resolve().parents[2];OUT=ROOT/'.local'/'upstream-crypto-tests'
if OUT.exists():raise SystemExit('Path exists: inspect evidence and choose a new target explicitly')
OUT.mkdir(parents=True)
records=[]
for name,version,expected in [('orchard','0.15.5','a3cb2b35534bba3c63fbf640dc6cd9dfd1ece2fae886cdab4ab1f1e380dd6ca1'),('halo2_gadgets','0.5.0','fb2a697cad929f706b7987fe804ad57d43622cd37463ba7e4d662a926fdcfea3')]:
 archive=OUT/f'{name}-{version}.crate';urllib.request.urlretrieve(f'https://static.crates.io/crates/{name}/{name}-{version}.crate',archive);assert hashlib.sha256(archive.read_bytes()).hexdigest()==expected
 with tarfile.open(archive) as f:f.extractall(OUT,filter='data')
 manifest=OUT/f'{name}-{version}'/'Cargo.toml';manifest.write_text(manifest.read_text()+'\n[workspace]\n')
 lock_name='orchard-tests.Cargo.lock' if name=='orchard' else 'halo2-gadgets-tests.Cargo.lock'
 lock=ROOT/'artifacts/crypto-tooling-locks'/lock_name
 if lock.exists(): (OUT/f'{name}-{version}'/'Cargo.lock').write_bytes(lock.read_bytes())
 records.append(dict(name=name,version=version,archive_sha256=expected,manifest_addition='empty workspace table for isolation'))
p=OUT/'orchard-0.15.5/src/circuit.rs';original=p.read_text()
start=original.index('    fn generate_circuit_instance_inner<');end=original.index('    #[derive(Clone, Copy, Debug, Eq, PartialEq)]\n    enum ProofFixtureEncoding',start)
helper=original[start:end].replace('fn generate_circuit_instance_inner<','fn cec_nonzero_fixture<').replace(') -> (Circuit, Instance) {',') -> (Circuit, Instance, Note) {')
needle='        let (_, fvk, spent_note) = Note::dummy(&mut rng, None, note_version);'
helper=helper.replace(needle,needle+'\n        let spent_note=Note::new(spent_note.recipient(),crate::value::NoteValue::from_raw(10),spent_note.rho(),note_version,&mut rng);')
helper=helper.replace('                cross_address_disabled: false,\n            },\n        )','                cross_address_disabled: false,\n            },\n            spent_note,\n        )')
insert=helper+(ROOT/'tools/crypto/upstream_witness_tests.rs').read_text()
p.write_text(original.replace('mod tests {','mod tests {\n'+insert,1));records.append(dict(target='orchard-0.15.5/src/circuit.rs',original_sha256=hashlib.sha256(original.encode()).hexdigest(),insert_sha256=hashlib.sha256(insert.encode()).hexdigest(),result_sha256=hashlib.sha256(p.read_bytes()).hexdigest()))
# The sources remain independent targets, never replacing runtime dependencies.
(OUT/'source-manifest.json').write_text(json.dumps(records,indent=2)+'\n');print(OUT)
