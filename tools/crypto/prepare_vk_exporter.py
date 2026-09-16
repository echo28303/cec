#!/usr/bin/env python3
"""Prepare isolated additive VK exporter from authenticated upstream archives.
No edits to Cargo's cache, the original spec, or the runtime's dependency graph.
Run from the CEC repository root. Building/running is a separate explicit command.
"""
import hashlib, json, pathlib, shutil, tarfile, urllib.request
ROOT=pathlib.Path(__file__).resolve().parents[2]
OUT=ROOT/'.local'/'vk-exporter'
SOURCES={'orchard':('0.15.5','a3cb2b35534bba3c63fbf640dc6cd9dfd1ece2fae886cdab4ab1f1e380dd6ca1'),
         'halo2_proofs':('0.3.5','f5aca1c66059a919227dec97444a11a4350d2f9c820ca48690988f0aa0e81cbf')}
if OUT.exists():
    raise SystemExit('Exporter path already exists; inspect existing evidence before choosing a fresh path.')
OUT.mkdir(parents=True)
records=[]
for name,(version,expected) in SOURCES.items():
    archive=OUT/f'{name}-{version}.crate'
    url=f'https://static.crates.io/crates/{name}/{name}-{version}.crate'
    urllib.request.urlretrieve(url,archive)
    digest=hashlib.sha256(archive.read_bytes()).hexdigest()
    if digest!=expected: raise SystemExit(f'Bad upstream checksum for {name}')
    with tarfile.open(archive) as f: f.extractall(OUT,filter='data')
    records.append(dict(name=name,version=version,url=url,sha256=digest))
for name,source,target in [('halo2_proofs','vk_export_halo2.rs','src/plonk.rs'),('halo2_proofs','vk_export_domain.rs','src/poly/domain.rs'),('orchard','vk_export_orchard.rs','src/circuit.rs')]:
    version=SOURCES[name][0];path=OUT/f'{name}-{version}'/target
    append=(ROOT/'tools'/'crypto'/source).read_bytes()
    original=path.read_bytes();path.write_bytes(original+b'\n'+append)
    records.append(dict(target=f'{name}-{version}/{target}',original_sha256=hashlib.sha256(original).hexdigest(),appended_source=source,append_sha256=hashlib.sha256(append).hexdigest(),result_sha256=hashlib.sha256(path.read_bytes()).hexdigest()))
(OUT/'src').mkdir()
shutil.copyfile(ROOT/'tools'/'crypto'/'vk_export_main.rs',OUT/'src'/'main.rs')
(OUT/'Cargo.toml').write_text('''[package]
name = "cec-vk-exporter"
version = "0.1.0"
edition = "2024"
[workspace]
[dependencies]
cec-crypto = { path = "../../crates/cec-crypto" }
orchard = { version = "=0.15.5", features = ["verifier-fingerprint"] }
sha2 = "=0.10.9"
hex = "=0.4.3"
serde_json = "=1.0.145"
[patch.crates-io]
orchard = { path = "orchard-0.15.5" }
halo2_proofs = { path = "halo2_proofs-0.3.5" }
''')
lock=ROOT/'artifacts/crypto-tooling-locks/vk-exporter.Cargo.lock'
if lock.exists(): shutil.copyfile(lock,OUT/'Cargo.lock')
(OUT/'source-manifest.json').write_text(json.dumps(records,indent=2)+'\n')
print(OUT)
