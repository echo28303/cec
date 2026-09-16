#!/usr/bin/env python3
"""Freeze the observed native profile after a successful local key export.
Run after the workspace lock/feature selection is final. This does not run proofs.
"""
import hashlib,json,pathlib,subprocess,tomllib
ROOT=pathlib.Path(__file__).resolve().parents[2]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')
def h(tag,*fields):
 t=tag.encode('ascii');b=b'CEC\0'+len(t).to_bytes(2,'little')+t+len(fields).to_bytes(2,'little')
 for f in fields:b+=len(f).to_bytes(8,'little')+f
 return hashlib.sha256(b).hexdigest()
art=ROOT/'artifacts';lock=tomllib.loads((ROOT/'Cargo.lock').read_text())
meta=json.loads(subprocess.check_output(['cargo','metadata','--locked','--format-version','1','--filter-platform','x86_64-unknown-linux-gnu'],cwd=ROOT))
packages={x['id']:x for x in meta['packages']}
names={'orchard','halo2_proofs','halo2_gadgets','pasta_curves','reddsa','zcash_note_encryption','incrementalmerkletree','ed25519-dalek'}
nodes={n['id']:n for n in meta['resolve']['nodes']}
consensus_ids={p['id'] for p in meta['packages'] if p['name'] in {'cec-core','cec-crypto'}}
frontier=list(consensus_ids)
while frontier:
 for edge in nodes[frontier.pop()]['deps']:
  if any(k['kind'] in (None,'normal','build') for k in edge['dep_kinds']) and edge['pkg'] not in consensus_ids:
   consensus_ids.add(edge['pkg']);frontier.append(edge['pkg'])
consensus_versions={(packages[i]['name'],packages[i]['version']) for i in consensus_ids}
critical=[dict(name=x['name'],version=x['version'],checksum_or_commit=x['checksum']) for x in lock['package'] if x['name'] in names and (x['name'],x['version']) in consensus_versions]
excluded=[dict(name=x['name'],version=x['version'],checksum=x['checksum'],reason='outside cec-core and cec-crypto runtime closure; transport or tooling only') for x in lock['package'] if x['name'] in names and (x['name'],x['version']) not in consensus_versions]
critical.sort(key=lambda x:(x['name'],x['version'],x['checksum_or_commit']))
assert len(critical)==len(names),'Review duplicate crypto implementations before freezing'
features=sorted(f"{packages[n['id']]['name']}@{packages[n['id']]['version']}/{f}" for n in meta['resolve']['nodes'] if n['id'] in consensus_ids and packages[n['id']]['name'] in names for f in n['features'])
assert not any('/test-dependencies' in f or '/unstable-' in f or '/legacy_compatibility' in f or '/batch' in f and f.startswith('ed25519-dalek') for f in features),'Unexpected reference crypto feature'
facts=json.loads((art/'native-facts.json').read_text())
fingerprint=dict(method='sha256-cec-orchard-vk-canonical-v1',value_hex=sha(art/'verification-key.bin'))
profile=dict(schema_version='cec-crypto-profile-v0',profile_name='CEC-ORCHARD-FIXED-V2',protocol_version='V2',circuit_version='FixedPostNu6_2',value_pool='Orchard',proof_system='halo2-ipa-pasta',spend_authorization='RedPallas',validator_signature='Ed25519-strict-individual',tree_depth=32,actions_per_payment=2,wire_revision=0,native_empty_root_hex=facts['native_empty_root_hex'],proof_length_bytes=facts['proof_length_bytes'],verification_key_fingerprint=fingerprint,consensus_crypto_dependencies=critical,crypto_features=features)
(art/'crypto-profile.json').write_bytes(canon(profile))
export_source=ROOT/'.local/vk-exporter/source-manifest.json'
vector_hashes={p.name:sha(p) for p in sorted((art/'native-vectors').iterdir()) if p.is_file()}
manifest=dict(schema_version='cec-crypto-provenance-v0',profile_id_hex=h('PROFILE',canon(profile)),cargo_lock_sha256=sha(ROOT/'Cargo.lock'),rust_toolchain=subprocess.check_output(['rustc','--version','--verbose'],cwd=ROOT,text=True).strip(),circuit_selector='OrchardCircuitVersion::FixedPostNu6_2',bundle_selector='BundleVersion::orchard_v2',proof_length_bytes=facts['proof_length_bytes'],tree_depth=32,wire_adapter_revision=0,verification_key_fingerprint=fingerprint,verification_key_encoding_bytes=(art/'verification-key.bin').stat().st_size,crypto_packages=critical,crypto_features=features,public_vector_sha256=vector_hashes,exporter_source_manifest=json.loads(export_source.read_text()),exporter_source_manifest_sha256=sha(export_source),exporter_helpers={p.name:sha(p) for p in sorted((ROOT/'tools/crypto').glob('vk_export_*.rs'))},runtime_dependencies_unmodified=True,excluded_matching_packages=excluded,consensus_dependency_roots=["cec-core","cec-crypto"])
manifest['tooling_lock_sha256']={p.name:sha(p) for p in sorted((art/'crypto-tooling-locks').glob('*'))}
manifest['reproduction_script_sha256']={p.name:sha(p) for p in sorted((ROOT/'tools/crypto').glob('*.py'))}
(art/'crypto-provenance.json').write_text(json.dumps(manifest,sort_keys=True,indent=2)+'\n')
deps=[dict(x,source=next(p['source'] for p in lock['package'] if p['name']==x['name'] and p['version']==x['version'])) for x in critical]
required=dict(schema_version='cec-crypto-lock-v0',status='VERIFIED_LOCAL',profile_name='CEC-ORCHARD-FIXED-V2',protocol_version='V2',circuit_version='FixedPostNu6_2',value_pool='Orchard',validator_signature='Ed25519-strict-individual',rust_toolchain=manifest['rust_toolchain'],cargo_lock_sha256=manifest['cargo_lock_sha256'],verification_key_fingerprint=fingerprint,proof_length_bytes=facts['proof_length_bytes'],native_empty_root_hex=facts['native_empty_root_hex'],dependencies=deps,enabled_features=features,compatibility_report_sha256=sha(ROOT.parent/'cec-support/reports/P0-crypto.md'),positive_vector_sha256=sha(art/'native-vectors/payment.bin'),negative_vector_sha256=sha(art/'native-vectors/duplicate-nullifier.bin'))
(art/'crypto-lock.json').write_text(json.dumps(required,sort_keys=True,indent=2)+'\n')
print(json.dumps({'profile_id_hex':manifest['profile_id_hex'],'cargo_lock_sha256':manifest['cargo_lock_sha256'],'fingerprint':fingerprint,'features':features},indent=2))
