#!/usr/bin/env python3
"""Independently check all public CEC vector slices and bind their exact bytes.

This verifies encoding and hashes, not native proofs. Native generation and the
additive VK-exporter verification have separate required command records.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct

ROOT = Path(__file__).resolve().parents[2]
CORE = {'genesis.bin', 'payment.bin', 'respend.bin', 'merge.bin',
        'duplicate-nullifier.bin', 'roundtrip.json'}
DERIVED = {'header.bin', 'unsigned-body.bin', 'payment-preimage.bin', 'proof.bin',
           'spend-signatures.bin', 'binding-signature.bin', 'wallet-digest.bin',
           'transaction-id.bin', 'genesis-unsigned-body.bin', 'encoding.json'}


def require(ok, code):
    if not ok:
        raise ValueError(code)


def read(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as handle:
        before = os.fstat(handle.fileno())
        require(stat.S_ISREG(before.st_mode) and 0 <= before.st_size <= 1024 * 1024,
                'PUBLIC_VECTOR_BOUND')
        data = handle.read(before.st_size + 1)
        after = os.fstat(handle.fileno())
        require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) ==
                (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
                and len(data) == before.st_size, 'PUBLIC_VECTOR_CHANGED')
        return data


def digest(data):
    return hashlib.sha256(data).hexdigest()


def pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, 'DUPLICATE_JSON_MEMBER')
        result[key] = value
    return result


def invalid_number(_value):
    raise ValueError('NONFINITE_JSON_NUMBER')


def load(data):
    return json.loads(data.decode('utf-8'), object_pairs_hook=pairs,
                      parse_constant=invalid_number)


def identifier(value):
    require(type(value) is str and re.fullmatch('[0-9a-f]{64}', value),
            'PUBLIC_ID_ENCODING')
    return bytes.fromhex(value)


def h(tag, *fields):
    encoded = tag.encode()
    result = b'CEC\0' + struct.pack('<H', len(encoded)) + encoded + struct.pack('<H', len(fields))
    for value in fields:
        result += struct.pack('<Q', len(value)) + value
    return hashlib.sha256(result).digest()


def verify(directory):
    require({entry.name for entry in directory.iterdir()} == CORE | DERIVED,
            'EXACT_VECTOR_ALLOWLIST')
    data = {name: read(directory / name) for name in sorted(CORE | DERIVED)}
    meta = load(data['roundtrip.json'])
    required_selection = {
        'profile_name': 'CEC-IRONWOOD-V3', 'bundle_selector': 'BundleVersion::ironwood_v3',
        'value_pool': 'Ironwood', 'protocol_version': 'V3', 'note_version': 'V3',
        'circuit_version': 'PostNu6_3', 'payment_flags': 7, 'genesis_flags': 6,
        'native_v3_note_decryption': True, 'native_duplicate_proof_and_auth_valid': True,
    }
    require(type(meta) is dict and all(type(meta.get(k)) is type(v) and meta[k] == v
            for k, v in required_selection.items()), 'VECTOR_PROFILE')
    require(type(meta['fee']) is int and 0 <= meta['fee'] <= (1 << 63) - 1
            and type(meta['issued']) is int and 0 < meta['issued'] <= (1 << 63) - 1,
            'VECTOR_VALUE_ENCODING')
    header = struct.pack('<H', 0) + identifier(meta['network_id']) + identifier(meta['config_hash'])
    header += identifier(meta['profile_id']) + struct.pack('<QQB', 0, meta['fee'], 1)
    require(len(header) == 115, 'HEADER_LENGTH')
    for name in ('payment.bin', 'respend.bin', 'merge.bin', 'duplicate-nullifier.bin'):
        payment = data[name]
        require(len(payment) == 9257 and payment[:115] == header
                and payment[115] == 7 and payment[156] == 2, 'PAYMENT_SHAPE')
        require(struct.unpack_from('<q', payment, 116)[0] == meta['fee']
                and struct.unpack_from('<I', payment, 1797)[0] == 7264, 'PAYMENT_FIELDS')
    payment, genesis = data['payment.bin'], data['genesis.bin']
    require(len(genesis) == 9142 and genesis[0] == 6 and genesis[41] == 2
            and struct.unpack_from('<q', genesis, 1)[0] == -meta['issued']
            and struct.unpack_from('<I', genesis, 1682)[0] == 7264, 'GENESIS_FIELDS')
    wallet_digest = h('WALLET-AUTH', payment[:-192])
    tx_id = h('TX-ID', payment)
    require(wallet_digest == identifier(meta['wallet_digest'])
            and tx_id == identifier(meta['payment_tx_id'])
            and h('TX-ID', data['respend.bin']) == identifier(meta['respend_tx_id']),
            'VECTOR_DIGEST')
    # Derive each exported slice independently from the genuine complete bytes.
    parts = {
        'header.bin': header, 'unsigned-body.bin': payment[115:-192],
        'payment-preimage.bin': payment[:-192], 'proof.bin': payment[1801:9065],
        'spend-signatures.bin': payment[-192:-64], 'binding-signature.bin': payment[-64:],
        'wallet-digest.bin': wallet_digest, 'transaction-id.bin': tx_id,
        'genesis-unsigned-body.bin': genesis[:-192],
    }
    require(all(data[name] == value for name, value in parts.items()), 'DERIVED_VECTOR_MISMATCH')
    expected_encoding = {
        'schema_version': 'cec-native-wire-vectors-v0',
        'classification': 'public native proof and wire conformance artifacts; no private keys or witnesses',
        'header_bytes': 115, 'action_bytes': 820, 'unsigned_body_bytes': 8950,
        'proof_bytes': 7264, 'authorization_bytes': 192, 'payment_bytes': 9257,
        'genesis_bytes': 9142,
        'fields': {name: {'bytes': len(value), 'sha256': digest(value)}
                   for name, value in parts.items()},
    }
    # Canonical serialization after parsing preserves JSON type distinctions.
    encode = lambda value: json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)
    require(encode(load(data['encoding.json'])) == encode(expected_encoding),
            'ENCODING_MANIFEST_MISMATCH')
    return {name: digest(value) for name, value in data.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--vectors', type=Path, default=ROOT / 'artifacts/native-vectors')
    args = parser.parse_args()
    source = digest(read(Path(__file__)))
    vector_sha256 = verify(args.vectors)
    require(source == digest(read(Path(__file__))), 'CHECKER_SOURCE_CHANGED')
    print(json.dumps({
        'schema': 'cec-native-vector-encoding-v1', 'status': 'PASS',
        'profile_name': 'CEC-IRONWOOD-V3', 'payment_flags': 7, 'genesis_flags': 6,
        'checker_sha256': source, 'vector_sha256': vector_sha256,
    }))


if __name__ == '__main__':
    main()
