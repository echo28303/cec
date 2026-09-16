#!/usr/bin/env python3
"""Validate the original lock schema and every required local artifact reference."""
import hashlib,json,pathlib
from jsonschema import Draft202012Validator
root=pathlib.Path(__file__).resolve().parents[2];art=root/'artifacts'
load=lambda p:json.loads(p.read_text());sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
schema=load(art/'schemas/crypto-lock.schema.json');lock=load(art/'crypto-lock.json')
Draft202012Validator.check_schema(schema);Draft202012Validator(schema).validate(lock)
assert sha(art/'schemas/crypto-lock.schema.json')==load(art/'schemas/provenance.json')['sha256']
for field,path in [('cargo_lock_sha256',root/'Cargo.lock'),('compatibility_report_sha256',root.parent/'cec-support/reports/P0-crypto.md'),('positive_vector_sha256',art/'native-vectors/payment.bin'),('negative_vector_sha256',art/'native-vectors/duplicate-nullifier.bin')]:assert lock[field]==sha(path),(field,path)
assert lock['verification_key_fingerprint']['value_hex']==sha(art/'verification-key.bin')
print(json.dumps({'status':'PASS','schema':'original crypto-lock.schema.json, Draft 2020-12','schema_sha256':sha(art/'schemas/crypto-lock.schema.json'),'lock_sha256':sha(art/'crypto-lock.json'),'references_verified':5}))
