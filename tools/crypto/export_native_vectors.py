#!/usr/bin/env python3
"""Extract named public doc05 conformance slices from genuine native test vectors."""
import argparse,pathlib,hashlib,json,struct
root=pathlib.Path(__file__).resolve().parents[2]
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--vectors',type=pathlib.Path,default=root/'artifacts/native-vectors')
d=parser.parse_args().vectors;p=(d/'payment.bin').read_bytes();g=(d/'genesis.bin').read_bytes();m=json.loads((d/'roundtrip.json').read_text())
assert len(p)==9257 and len(g)==9142
assert p[115]==7 and g[0]==6,'Ironwood flags required'
parts={'header.bin':p[:115],'unsigned-body.bin':p[115:-192],'payment-preimage.bin':p[:-192],'proof.bin':p[1801:9065],'spend-signatures.bin':p[-192:-64],'binding-signature.bin':p[-64:],'wallet-digest.bin':bytes.fromhex(m['wallet_digest']),'transaction-id.bin':bytes.fromhex(m['payment_tx_id']),'genesis-unsigned-body.bin':g[:-192]}
for name,data in parts.items():(d/name).write_bytes(data)
(d/'encoding.json').write_text(json.dumps({'schema_version':'cec-native-wire-vectors-v0','classification':'public native proof and wire conformance artifacts; no private keys or witnesses','header_bytes':115,'action_bytes':820,'unsigned_body_bytes':8950,'proof_bytes':7264,'authorization_bytes':192,'payment_bytes':9257,'genesis_bytes':9142,'fields':{name:{'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest()} for name,data in parts.items()}},indent=2)+'\n')
print('Exported nine public binary conformance slices and encoding.json')
