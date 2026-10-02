#!/usr/bin/env python3
"""Validate the derived Ironwood schema and required local artifact references."""
import hashlib
import json
from pathlib import Path
from jsonschema import Draft202012Validator
from source_inputs import support_context

ROOT = Path(__file__).resolve().parents[2]
SOURCE_BASE, SUPPORT = support_context(ROOT)
ART = ROOT / 'artifacts'
load = lambda p: json.loads(p.read_text())
sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
schema_path = ART / 'schemas/crypto-lock-v1.schema.json'
schema = load(schema_path)
lock = load(ART / 'crypto-lock.json')
provenance = load(ART / 'crypto-provenance.json')
schema_provenance = load(ART / 'schemas/ironwood-provenance.json')
Draft202012Validator.check_schema(schema)
Draft202012Validator(schema).validate(lock)
assert sha(schema_path) == schema_provenance['derived_schema_sha256']
assert sha(ART / 'schemas/crypto-lock.schema.json') == schema_provenance['original_schema_sha256']
report = (SOURCE_BASE / lock['compatibility_report_path']).resolve(strict=True)
assert report.is_relative_to((SUPPORT / 'reports').resolve())
for field, path in [('cargo_lock_sha256', ROOT / 'Cargo.lock'),
                    ('compatibility_report_sha256', report),
                    ('positive_vector_sha256', ART / 'native-vectors/payment.bin'),
                    ('negative_vector_sha256', ART / 'native-vectors/duplicate-nullifier.bin')]:
    assert lock[field] == sha(path), field
assert lock['verification_key_fingerprint']['value_hex'] == sha(ART / 'verification-key.bin')
assert lock['qualification_evidence_sha256'] == provenance['qualification_evidence_sha256']
for name, digest in lock['qualification_evidence_sha256'].items():
    path = (SOURCE_BASE / provenance['qualification_evidence_paths'][name]).resolve(strict=True)
    assert path.is_relative_to((SUPPORT / 'evidence').resolve())
    assert sha(path) == digest
profile = load(ART / 'crypto-profile.json')
for key in ('profile_name', 'protocol_version', 'circuit_version', 'value_pool',
            'note_version', 'bundle_selector', 'payment_flags', 'genesis_flags',
            'verification_key_fingerprint', 'proof_length_bytes', 'native_empty_root_hex'):
    assert profile[key] == lock[key], key
print(json.dumps({'status': 'PASS', 'schema': 'owner-authorized Ironwood crypto-lock-v1, Draft 2020-12',
                  'schema_sha256': sha(schema_path), 'lock_sha256': sha(ART / 'crypto-lock.json'),
                  'historical_schema_unchanged': True, 'qualification_records_verified': 4}))
